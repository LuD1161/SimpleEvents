// Package conformance holds the strict, vendor-typed check for okta records, registered with sdk/conformance
// under the source's event kind. Only tests and the evaluation harness import it, so the vendor types it uses
// stay out of the generator binary.
package conformance

import (
	"encoding/json"

	okta "github.com/okta/okta-sdk-golang/v2/okta"

	"github.com/LuD1161/SimpleEvents/sdk/conformance"
)

func init() {
	conformance.Register(conformance.Check{Kind: "okta.system_log", Reference: "okta-sdk-golang LogEvent, DisallowUnknownFields, plus three path-aware documented extras", Fn: Okta})
}

// Okta decodes one System Log record into okta-sdk-golang's LogEvent with unknown fields rejected, after
// removing exactly three allow-listed paths. The SDK lags the current okta-management-openapi-spec, which is
// the reference for these; our records are not wrong:
//
//   - device (top level): absent from the spec's LogEvent schema, but present in the spec's ListLogs example
//     together with a LogDevice schema. Its keys are snake_case per that example. Must be an object or null.
//   - actor.detailEntry: the spec's LogActor names this field detailEntry where the SDK still has detail.
//     Must be an object or null (the spec example shows null).
//   - authenticationContext.rootSessionId: in the spec's ListLogs example, absent from the SDK's type.
//     Must be a string or null.
//
// Null is accepted for each of the three: a system-initiated event has no device or session to name, and the
// source emits an explicit null there (the SDK types decode null as absent).
//
// Spec: https://github.com/okta/okta-management-openapi-spec (dist/current/management-minimal.yaml) and
// https://developer.okta.com/docs/reference/api/system-log/
// Keys under debugContext.debugData are not allow-listed because the SDK types it as a free map; the spec
// calls its content "not a data contract".
func Okta(line []byte) []conformance.Violation {
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		return []conformance.Violation{{Check: "json", Detail: err.Error()}}
	}
	var out []conformance.Violation
	bad := func(path, want string) {
		out = append(out, conformance.Violation{Check: "extra_type", Detail: path + " is not " + want})
	}
	if v, ok := m["device"]; ok {
		if _, isObj := v.(map[string]any); !isObj && v != nil {
			bad("device", "an object")
		}
		delete(m, "device")
	}
	if a, ok := m["actor"].(map[string]any); ok {
		if v, ok := a["detailEntry"]; ok {
			if _, isObj := v.(map[string]any); !isObj && v != nil {
				bad("actor.detailEntry", "an object")
			}
			delete(a, "detailEntry")
		}
	}
	if ac, ok := m["authenticationContext"].(map[string]any); ok {
		if v, ok := ac["rootSessionId"]; ok {
			if _, isStr := v.(string); !isStr && v != nil {
				bad("authenticationContext.rootSessionId", "a string")
			}
			delete(ac, "rootSessionId")
		}
	}
	b, _ := json.Marshal(m)
	var le okta.LogEvent
	if err := conformance.StrictDecode(b, &le); err != nil {
		return append(out, conformance.Violation{Check: "strict_decode", Detail: err.Error()})
	}
	if le.Uuid == "" || le.EventType == "" || le.Actor == nil || le.Client == nil || le.Outcome == nil ||
		le.Transaction == nil || le.AuthenticationContext == nil || le.SecurityContext == nil || le.Published == nil {
		out = append(out, conformance.Violation{Check: "typed_fields", Detail: "a typed LogEvent field did not decode"})
	}
	return out
}
