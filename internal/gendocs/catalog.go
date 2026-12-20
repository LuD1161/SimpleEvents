package main

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/engine"
	"github.com/LuD1161/SimpleEvents/sdk"
)

// catalog holds, for every event the sources emit, when it fires, the UI action that produces it in the real
// product, and the transitive events it implies or causes. It is hand-written knowledge, but it cannot drift
// from the code: TestCatalogCoversEmissions fails if a source emits an event without a row here, or a row
// names an event no source emits. UI actions describe the documented console/admin paths of each product;
// where a product does not document the path behind a call, the row or its source's note says so. Transitive
// notes describe documented product behaviour, not emitted records; a claim that rests on inference instead of
// a cited vendor page is marked inferred. The vendor pages behind each source are linked in the rendered
// document (docs/events.md).
type eventDoc = sdk.EventDoc

// key is "source\x1fdiscriminator" with the source's own event id (kind for AWS's two shapes, the raw
// event name for the rest).
func key(source, id string) string { return source + "\x1f" + id }

// catalogs are the registered sections (sdk.RegisterEventCatalog), one per source, keyed by kind. Sources
// register at init, so the index is built on first use.
var catalogs = sync.OnceValue(func() map[string]sdk.EventCatalog {
	m := map[string]sdk.EventCatalog{}
	for _, c := range sdk.EventCatalogs() {
		m[c.Kind] = c
	}
	return m
})

// catalog indexes every registered row by key.
var catalog = sync.OnceValue(func() map[string]eventDoc {
	m := map[string]eventDoc{}
	for _, c := range sdk.EventCatalogs() {
		for _, r := range c.Rows {
			m[key(c.Kind, r.ID)] = r.Doc
		}
	}
	return m
})

// eventID extracts a source's own event discriminator (its event name) from a record, using the source's
// registered EventName.
func eventID(source string, rec map[string]any) (string, bool) {
	if c, ok := catalogs()[source]; ok && c.Namer() != nil {
		return c.Namer()(rec)
	}
	return "", false
}

// CatalogCoverage checks the catalog against what the sources actually emit: every emitted event needs a
// row, and every row needs an emitted event.
func CatalogCoverage(reg *core.Registry) error {
	emitted := map[string]bool{}
	c := core.NewCtx(17)
	for _, src := range reg.Sources() {
		// Each source draws from its own fresh context, so a change to one source's scenarios does not move the
		// draws that must reach another source's rarest baseline events.
		c = core.NewCtx(17)
		// Sixteen weeks of slots: deploys, lookalikes and organization changes follow the clock, so the rare ones
		// (a branch protection setting the remediation tool changes) need weeks to appear.
		for i := 0; i < 40000; i++ {
			e := src.Baseline(c, 1793491200+float64(i)*240)
			if rec, ok := e.Record.(map[string]any); ok {
				if id, ok := eventID(e.Source, rec); ok {
					emitted[key(e.Source, id)] = true
				}
			}
		}
		// A source with replayed sequences (the AWS API runs) drives them itself: the queue spreads one run over as
		// many slots as it has records, more than the sweep can spare at the planned share.
		if s, ok := src.(interface{ Sweep(*sdk.Ctx, func(sdk.Ev)) }); ok {
			s.Sweep(c, func(e core.Ev) {
				if rec, ok := e.Record.(map[string]any); ok {
					if id, ok := eventID(e.Source, rec); ok {
						emitted[key(e.Source, id)] = true
					}
				}
			})
		}
		for _, sc := range src.Scenarios() {
			for run := 0; run < 8; run++ { // scenario variants (for example StopLogging vs DeleteTrail) are picked
				for _, e := range core.GenerateIncident(c, sc, 1793491200, sc.Name+"-cov") {
					if rec, ok := e.Record.(map[string]any); ok {
						if id, ok := eventID(e.Source, rec); ok {
							emitted[key(e.Source, id)] = true
						}
					}
				}
			}
		}
	}
	// Cross-source stories emit through exported halves of the sources; some events (the change stories' user
	// lifecycle) come only from them.
	for _, sc := range reg.Scenarios() {
		if !sc.Story() {
			continue
		}
		for _, e := range core.GenerateIncident(c, sc, 1793491200, sc.Name+"-cov") {
			if rec, ok := e.Record.(map[string]any); ok {
				if id, ok := eventID(e.Source, rec); ok {
					emitted[key(e.Source, id)] = true
				}
			}
		}
	}
	// Planned credential changes (identities.lifecycle) are pinned records, not baseline slots: plan eight weeks
	// with a rotation every few days, and render them.
	lc := *config.DefaultLifecycle()
	perDay := 0.3
	lc.Credentials.LongLivedKey.Rotate = config.Rate{PerDay: &perDay}
	pinned, _ := engine.PlanLifecycle(c, reg.Sources(), 1793491200, 1793491200+20000*240, &lc)
	c.Lifecycle = nil
	for _, e := range pinned {
		if rec, ok := e.Record.(map[string]any); ok {
			if id, ok := eventID(e.Source, rec); ok {
				emitted[key(e.Source, id)] = true
			}
		}
	}
	// Stream-only GitHub entries (github.stream, off by default): switch them on with the documented example
	// values and draw a few thousand slots from the github source.
	if g := c.World.GitHub; g != nil && g.Stream == nil {
		on := *g
		on.Stream = config.ExampleGitHubStream()
		c.World.GitHub = &on
		for _, src := range reg.Sources() {
			if src.Kind() != "github.audit" {
				continue
			}
			for i := 0; i < 4000; i++ {
				e := src.Baseline(c, 1793491200+float64(i)*240)
				if rec, ok := e.Record.(map[string]any); ok {
					if id, ok := eventID(e.Source, rec); ok {
						emitted[key(e.Source, id)] = true
					}
				}
			}
		}
		c.World.GitHub = g
	}
	var missing, stale []string
	for k := range emitted {
		if _, ok := catalog()[k]; !ok {
			missing = append(missing, k)
		}
	}
	for k := range catalog() {
		if !emitted[k] {
			stale = append(stale, k)
		}
	}
	if len(missing) > 0 || len(stale) > 0 {
		return fmt.Errorf("catalog out of sync: missing rows for %v; stale rows for %v", missing, stale)
	}
	return nil
}

// EventsDoc renders docs/events.md: the event catalog, grouped by source.
func EventsDoc(reg *core.Registry) string {
	bySource := map[string][]string{}
	for k := range catalog() {
		source, id, _ := strings.Cut(k, "\x1f")
		bySource[source] = append(bySource[source], id)
	}
	cats := catalogs()
	var sb strings.Builder
	sb.WriteString("# Event catalog\n\nWhat fires when: every event the generator emits, the real-world trigger behind it, the UI action that produces it in the actual product, and the transitive events it implies or causes. Generated by `go generate` from each source's `sources/<name>/catalog.go`, assembled by `internal/gendocs`; CI fails if this file drifts. The catalog is pinned to the sources by a test: a new event cannot merge without a documented row, and a removed event cannot leave one behind.\n\nEach source section links the vendor pages its claims rest on. Transitive notes describe documented product behaviour; a claim that rests on inference instead of a cited page is marked inferred, and UI paths the vendor does not document are called out in the section note.\n")
	for _, src := range reg.Sources() {
		ids := bySource[src.Kind()]
		if len(ids) == 0 {
			continue
		}
		sort.Strings(ids)
		sb.WriteString("\n## " + cats[src.Kind()].Title + " (`" + src.Kind() + "`)\n\n")
		if r := cats[src.Kind()].VendorRefs; r != "" {
			sb.WriteString("Vendor reference: " + r + "\n\n")
		}
		if n := cats[src.Kind()].Notes; n != "" {
			sb.WriteString(n + "\n\n")
		}
		sb.WriteString("| Event | When it fires | UI action | Transitive events |\n|---|---|---|---|\n")
		for _, id := range ids {
			d := catalog()[key(src.Kind(), id)]
			cell := func(s string) string {
				if s == "" {
					return "n/a"
				}
				return esc(s)
			}
			sb.WriteString("| `" + esc(id) + "` | " + cell(d.When) + " | " + cell(d.UI) + " | " + cell(d.Transitive) + " |\n")
		}
	}
	return sb.String()
}
