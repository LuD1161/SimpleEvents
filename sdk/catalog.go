package sdk

import (
	"sort"
	"sync"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// EventDoc documents one event a source emits: when it fires, the UI action that produces it in the real product,
// and the transitive events it implies or causes. It is rendered into docs/events.md.
type EventDoc struct {
	When       string
	UI         string
	Transitive string
}

// EventRow is one documented event, keyed by the source's own event name (see EventCatalog.EventName).
type EventRow struct {
	ID  string
	Doc EventDoc
}

// EventCatalog is a source's section of docs/events.md. The documentation generator checks it against what the
// source emits: an emitted event without a row, or a row no event matches, fails the build.
type EventCatalog struct {
	Kind       string // event kind, for example aws.cloudtrail
	Title      string // section heading
	VendorRefs string // markdown links to the vendor pages the rows rest on
	Notes      string // per-source facts that shape whole groups of rows
	// EventName extracts the source's own event discriminator (the event name, for example
	// AwsApiCall/PutBucketAcl or user.mfa.factor.activate) from a record. It is not the label's event_id.
	EventName func(rec map[string]any) (string, bool)
	// EventID is the former name of EventName.
	//
	// Deprecated: set EventName. EventID is read only when EventName is nil, and will be removed before v1.0.
	EventID func(rec map[string]any) (string, bool)
	Rows    []EventRow
}

// Namer returns EventName, or the deprecated EventID when EventName is nil.
func (c EventCatalog) Namer() func(rec map[string]any) (string, bool) {
	if c.EventName != nil {
		return c.EventName
	}
	return c.EventID
}

var (
	catalogMu sync.Mutex
	catalogs  = map[string]EventCatalog{}
)

// RegisterEventCatalog records a source's event catalog. Call it from the source package's init. Registering a
// kind twice panics.
func RegisterEventCatalog(c EventCatalog) {
	catalogMu.Lock()
	defer catalogMu.Unlock()
	if _, dup := catalogs[c.Kind]; dup {
		panic("sdk: event catalog for " + c.Kind + " registered twice")
	}
	catalogs[c.Kind] = c
	if fn := c.Namer(); fn != nil {
		core.RegisterEventNamer(c.Kind, fn) // scenario anchors are matched by event name
	}
}

// EventCatalogs returns the registered event catalogs, sorted by kind.
func EventCatalogs() []EventCatalog {
	catalogMu.Lock()
	defer catalogMu.Unlock()
	out := make([]EventCatalog, 0, len(catalogs))
	for _, c := range catalogs {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}
