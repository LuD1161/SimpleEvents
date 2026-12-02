package acme

// The acme.audit section of docs/events.md. `go generate ./...` renders it, and the documentation generator
// checks it against what the source emits: an emitted event without a row, or a row nothing emits, fails.

import (
	"github.com/LuD1161/SimpleEvents/sdk"
)

func init() {
	sdk.RegisterEventCatalog(sdk.EventCatalog{
		Kind:  Kind,
		Title: "Acme audit log (template)",
		// TODO(vendor): markdown links to the vendor pages the rows rest on.
		VendorRefs: "TODO: [Acme audit log reference](https://example.com/docs/audit-log)",
		Notes:      "Template source for a fictional vendor. TODO: per-source facts that shape whole groups of rows.",
		EventName:  eventID,
		Rows:       eventRows,
	})
}

// eventID extracts the source's own event discriminator from a record: the field that names what happened.
func eventID(rec map[string]any) (string, bool) {
	id, _ := rec["action"].(string)
	return id, id != ""
}

// eventRows documents every event the source emits, baseline and scenarios. One row per event id.
// TODO(vendor): When is when the generator emits it; UI is the click path in the real product that produces
// it; Transitive is what it implies or causes elsewhere.
var eventRows = []sdk.EventRow{
	{ID: "user.session.start", Doc: sdk.EventDoc{
		When:       "A person signs in (baseline; also the first step of `acme_offboarded_api_key`).",
		UI:         "Sign-in page.",
		Transitive: "None.",
	}},
	{ID: "project.view", Doc: sdk.EventDoc{
		When:       "A person opens a project (baseline).",
		UI:         "Projects → project.",
		Transitive: "None.",
	}},
	{ID: "project.update", Doc: sdk.EventDoc{
		When:       "A person changes a project's settings (baseline).",
		UI:         "Projects → project → Settings → Save.",
		Transitive: "None.",
	}},
	{ID: "api_key.create", Doc: sdk.EventDoc{
		When:       "An offboarded person's account creates an API key (`acme_offboarded_api_key`).",
		UI:         "Settings → API keys → Create key.",
		Transitive: "The key keeps working after the account is disabled, until someone revokes it.",
	}},
}
