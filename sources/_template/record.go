package acme

// Record shape. A record is plain JSON: maps, slices, strings, numbers, booleans and nil only. Never put a
// time.Time, a protobuf message or a vendor SDK struct in it: encoding/json does not follow vendor
// conventions. If you build records from SDK types, marshal them with the vendor's own marshaller first and
// store the result as a json.RawMessage or a decoded map[string]any.
//
// TODO(vendor): replace the fields below with the vendor's documented record, field for field: the same names,
// the same JSON types, the same nesting, the same timestamp format. Link the page each field comes from. Never
// copy values from a real tenant's logs; every value is synthetic (example.com addresses, RFC 5737 IPs, ids
// drawn from c).

import (
	"github.com/LuD1161/SimpleEvents/sdk"
)

const userAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"

// recordOpts are the parts of a record that differ between events.
type recordOpts struct {
	action string
	actor  map[string]any
	target map[string]any
	ip     string
}

// record builds one acme.audit record at ts. Ids come from c, so the same seed gives the same records.
func record(c *sdk.Ctx, ts float64, o recordOpts) map[string]any {
	return map[string]any{
		"id":        c.UUID(),
		"published": sdk.ISOMillis(ts),
		"action":    o.action,
		"actor":     o.actor,
		"target":    o.target,
		"client":    map[string]any{"ip": o.ip, "user_agent": userAgent},
		"outcome":   "success",
	}
}

// personActor is the actor object of a person. Its id is derived from the seed and the handle, so a person
// keeps one id for the whole run. The e-mail is the join key across sources: use p.Email() as it is, so the
// same person is the same string in every log.
func personActor(c *sdk.Ctx, p sdk.Person) map[string]any {
	return map[string]any{"type": "user", "id": "usr_" + c.StableB32(12, p.Handle), "email": p.Email()}
}

// projectTarget is a target object for routine actions.
// TODO(vendor): targets usually come from the world (c.World resources) or from configuration.
func projectTarget(c *sdk.Ctx) map[string]any {
	return map[string]any{"type": "project", "id": c.Hex(16),
		"name": sdk.Pick(c, []string{"billing-service", "data-pipeline", "web-frontend"})}
}
