// Package poison injects deliberately broken records (--poison) to test dead-letter routing and dedupe.
//
// A consumer must never crash on these. It should quarantine them (DLQ) with a reason, or, for
// duplicate_event_id_mutated_payload, notice that one event id carries two different payloads. Every poison
// record is an extra line placed right after the good event it was derived from, so --count still counts good
// events only. Labels carry scenario "poison", the class in "poison", and "derived_from" (the good event's id);
// event_id is null where the consumer would have no usable id.
//
// Classes are keyed by source Kind (aws.cloudtrail, gcp.audit, okta.system_log). A source without an entry gets
// the generic classes, truncated_json and duplicate_event_id_mutated_payload, which assume nothing about the
// record's shape. wrong_source_record applies only to single-source runs (in a mixed run a foreign record is
// valid traffic) and only when the foreign source is linked in.
//
// What real CloudTrail does with big payloads (AWS CloudTrail User Guide, "CloudTrail record contents"):
// requestParameters and responseElements have a 100 KB field limit and CloudTrail omits the field's content
// when it is exceeded; event data stores cap an event at 256 KB by default (1 MB if configured), and above the
// cap CloudTrail truncates fields in a documented order. So a real trail should not hand a consumer a 256 KB+
// requestParameters. The oversized_request_parameters poison tests a consumer's own size limits and is
// deliberately more than CloudTrail itself would produce. What CloudTrail does for GCP or for other byte limits
// is out of scope here.
//
// Importing this package (the binary does) sets engine.NewInjector. All randomness goes through core.Ctx.
package poison

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/engine"
)

// Source kinds the class tables are keyed by.
const (
	kindAWS  = "aws.cloudtrail"
	kindGCP  = "gcp.audit"
	kindOkta = "okta.system_log"
)

// oversize is the padding in bytes; the record ends up a little over this.
const oversize = 256 * 1024

func init() {
	engine.NewInjector = func(c *core.Ctx, rate float64, sources []string) (engine.Injector, error) {
		return New(core.Default, c, rate, sources), nil
	}
}

type class struct {
	run     func(c *core.Ctx, reg *core.Registry, e *core.Ev, rec map[string]any) (out any, reason string)
	foreign bool // needs a second source in the run, so single-source runs only
}

var (
	idKey   = map[string]string{kindAWS: "eventID", kindGCP: "insertId", kindOkta: "uuid"}
	timeKey = map[string]string{kindAWS: "eventTime", kindGCP: "timestamp", kindOkta: "published"}
	// otherKind says which source's record is "wrong" for a given source.
	otherKind = map[string]string{kindAWS: kindGCP, kindGCP: kindAWS, kindOkta: kindAWS}
)

var (
	truncatedJSON  = class{run: truncated}
	missingEventID = class{run: missingID}
	wrongSource    = class{run: foreign, foreign: true}
	timeIsInt      = class{run: timeInt}
	identityString = class{run: identityStr}
	versionDrift   = class{run: version}
	oversized      = class{run: oversizedFn}
	sameIDMutated  = class{run: sameID}

	// byKind lists the classes of each known source, in a fixed order (the order matters for determinism).
	byKind = map[string][]class{
		kindAWS:  {truncatedJSON, missingEventID, wrongSource, timeIsInt, identityString, versionDrift, oversized, sameIDMutated},
		kindGCP:  {truncatedJSON, missingEventID, wrongSource, timeIsInt, identityString, oversized, sameIDMutated},
		kindOkta: {truncatedJSON, missingEventID, wrongSource, timeIsInt, identityString, oversized, sameIDMutated},
	}
	// generic needs nothing from the record's shape; used for sources without an entry (github.audit,
	// google.workspace and any later source).
	generic = []class{truncatedJSON, sameIDMutated}
)

// Injector implements engine.Injector.
type Injector struct {
	reg    *core.Registry
	rate   float64
	single bool
}

// New builds an injector. sources are the --sources names of the run; reg supplies the foreign records.
func New(reg *core.Registry, _ *core.Ctx, rate float64, sources []string) *Injector {
	return &Injector{reg: reg, rate: rate, single: len(sources) == 1}
}

// Inject returns, with probability rate, one poison record derived from e. rendered is what the sink received.
func (in *Injector) Inject(c *core.Ctx, e *core.Ev, rendered any) []engine.Out {
	if c.Float() >= in.rate {
		return nil
	}
	rec, ok := deepCopy(rendered)
	if !ok {
		return nil
	}
	cands := generic
	if all, known := byKind[e.Source]; known {
		cands = nil
		for _, cl := range all {
			if cl.foreign && !in.foreignAvailable(e.Source) {
				continue
			}
			cands = append(cands, cl)
		}
	}
	cl := core.Pick(c, cands)
	out, reason := cl.run(c, in.reg, e, rec)

	id := e.Label.EventID
	if reason == "truncated_json" || reason == "missing_event_id" || reason == "wrong_source_record" {
		id = nil // no usable id in what the consumer receives
	}
	derived := ""
	if e.Label.EventID != nil {
		derived = *e.Label.EventID
	}
	rec2, _ := out.(map[string]any)
	if rec2 == nil {
		rec2 = map[string]any{}
	}
	return []engine.Out{{
		Ev: &core.Ev{TS: e.TS, Source: e.Source, Record: rec2, Account: e.Account, Region: e.Region, Log: e.Log,
			Label: core.Label{EventID: id, Source: e.Source, Scenario: "poison", Detections: []string{},
				Poison: reason, DerivedFrom: derived}},
		Rendered: out,
	}}
}

func (in *Injector) foreignAvailable(kind string) bool {
	if !in.single {
		return false
	}
	other, ok := otherKind[kind]
	if !ok {
		return false
	}
	_, ok = in.reg.ByKind(other)
	return ok
}

// deepCopy returns a private, mutable copy of a rendered record, or false when it is not a JSON object.
// Numbers stay json.Number so they survive the round trip exactly.
func deepCopy(rendered any) (map[string]any, bool) {
	var raw []byte
	switch v := rendered.(type) {
	case json.RawMessage:
		raw = v
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return nil, false
		}
		raw = b
	}
	if len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

// sub returns m[key] as a map, creating (or replacing a non-object value with) an empty one.
func sub(m map[string]any, key string) map[string]any {
	if s, ok := m[key].(map[string]any); ok {
		return s
	}
	s := map[string]any{}
	m[key] = s
	return s
}

func truncated(c *core.Ctx, _ *core.Registry, _ *core.Ev, rec map[string]any) (any, string) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(rec) // a map of plain JSON values always encodes
	s := strings.TrimSuffix(buf.String(), "\n")
	// Any proper prefix of an object is invalid JSON. Cut at 1..len-2.
	n := 1
	if len(s) > 3 {
		n = 1 + c.Intn(len(s)-2)
	}
	return s[:n], "truncated_json"
}

func missingID(_ *core.Ctx, _ *core.Registry, e *core.Ev, rec map[string]any) (any, string) {
	delete(rec, idKey[e.Source])
	return rec, "missing_event_id"
}

func foreign(c *core.Ctx, reg *core.Registry, e *core.Ev, _ map[string]any) (any, string) {
	if src, ok := reg.ByKind(otherKind[e.Source]); ok {
		if other, ok := deepCopy(src.Baseline(c, e.TS).Record); ok {
			return other, "wrong_source_record"
		}
	}
	// Unreachable while foreignAvailable gates the class. Never hand back the good record under a poison
	// label: an empty object is clearly not a valid record of any source.
	return map[string]any{}, "wrong_source_record"
}

func timeInt(_ *core.Ctx, _ *core.Registry, e *core.Ev, rec map[string]any) (any, string) {
	rec[timeKey[e.Source]] = int64(e.TS)
	return rec, "event_time_is_int"
}

func identityStr(_ *core.Ctx, _ *core.Registry, e *core.Ev, rec map[string]any) (any, string) {
	switch e.Source {
	case kindAWS:
		arn := "unknown"
		if id, ok := rec["userIdentity"].(map[string]any); ok {
			if a, ok := id["arn"].(string); ok {
				arn = a
			}
		}
		rec["userIdentity"] = arn
		return rec, "user_identity_is_string"
	case kindOkta:
		rec["actor"] = "priya.sharma@example.com"
		return rec, "actor_is_string"
	}
	rec["protoPayload"] = "authenticationInfo"
	return rec, "proto_payload_is_string"
}

func version(c *core.Ctx, _ *core.Registry, _ *core.Ev, rec map[string]any) (any, string) {
	v := core.Pick(c, []string{"0.9", "1.99"})
	rec["eventVersion"] = v
	return rec, "event_version_drift_" + v
}

func oversizedFn(c *core.Ctx, _ *core.Registry, e *core.Ev, rec map[string]any) (any, string) {
	pad := strings.Repeat("A", oversize+c.Range(1, 4095))
	switch e.Source {
	case kindOkta:
		rec["debugContext"] = map[string]any{"debugData": map[string]any{"padding": pad}}
		return rec, "oversized_debug_context"
	case kindAWS:
		sub(rec, "requestParameters")["padding"] = pad
		return rec, "oversized_request_parameters"
	}
	sub(sub(rec, "protoPayload"), "request")["padding"] = pad
	return rec, "oversized_request"
}

// sameID replays a record with the same id but a changed body, from networks.far_away.
func sameID(c *core.Ctx, _ *core.Registry, e *core.Ev, rec map[string]any) (any, string) {
	switch e.Source {
	case kindOkta:
		sub(rec, "client")["ipAddress"] = c.IPIn(c.World.Net.FarAway)
		rec["displayMessage"] = "mutated replay"
	case kindAWS:
		rec["sourceIPAddress"], rec["userAgent"] = c.IPIn(c.World.Net.FarAway), "mutated-replay/1.0"
	case kindGCP:
		pp := sub(rec, "protoPayload")
		sub(pp, "requestMetadata")["callerIp"] = c.IPIn(c.World.Net.FarAway)
		m, _ := pp["methodName"].(string)
		pp["methodName"] = m + ".mutated"
	default: // unknown source: change something without assuming its shape
		rec["mutated"] = c.Hex(8)
	}
	return rec, "duplicate_event_id_mutated_payload"
}

// Classes lists every class name the injector can emit, for documentation and tests.
func Classes() []string {
	return []string{"truncated_json", "missing_event_id", "wrong_source_record", "event_time_is_int",
		"user_identity_is_string", "actor_is_string", "proto_payload_is_string", "event_version_drift_0.9",
		"event_version_drift_1.99", "oversized_request_parameters", "oversized_request", "oversized_debug_context",
		"duplicate_event_id_mutated_payload"}
}

var _ engine.Injector = (*Injector)(nil)
