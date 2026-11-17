package okta

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	okta "github.com/okta/okta-sdk-golang/v2/okta"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/core/coretest"
)

const t0 = 1793491200.0 // 2026-11-01T00:00:00Z

func gen(c *core.Ctx, n int) []core.Ev {
	var out []core.Ev
	for i := 0; i < n; i++ {
		out = append(out, source{}.Baseline(c, t0+float64(i)))
	}
	return out
}

func TestSourceContract(t *testing.T) {
	var s core.Source = source{}
	coretest.AssertSourcePlain(t, s)
	if s.Name() != "okta" || s.Kind() != "okta.system_log" || s.DefaultWeight() != 0 {
		t.Fatal("identity or opt-in weight wrong")
	}
	for _, sc := range s.Scenarios() {
		if sc.Source != Kind || len(sc.Detections) == 0 {
			t.Fatalf("scenario %s: wrong source or no detections", sc.Name)
		}
	}
}

// Spec conformance: every emitted JSON field name must be one okta-sdk-golang's LogEvent (and its nested
// types, the vendor types for the System Log) knows, except the documented extras it does not model, and the
// wire values must decode into the vendor field types. published is Okta's millisecond ISO 8601 form
// (2024-08-13T15:58:20.353Z). The top-level `device` object is documented on the System Log API reference
// (https://developer.okta.com/docs/api/openapi/okta-management/management/tags/System-Log/) but absent from
// the SDK; LogClient.Device there is the client device string, a different field.
func TestSpecConformance(t *testing.T) {
	known := map[string]bool{}
	for _, rt := range []reflect.Type{
		reflect.TypeOf(okta.LogEvent{}), reflect.TypeOf(okta.LogActor{}), reflect.TypeOf(okta.LogClient{}),
		reflect.TypeOf(okta.LogAuthenticationContext{}), reflect.TypeOf(okta.LogSecurityContext{}),
		reflect.TypeOf(okta.LogOutcome{}), reflect.TypeOf(okta.LogTarget{}), reflect.TypeOf(okta.LogTransaction{}),
		reflect.TypeOf(okta.LogRequest{}), reflect.TypeOf(okta.LogIpAddress{}), reflect.TypeOf(okta.LogIssuer{}),
		reflect.TypeOf(okta.LogUserAgent{}), reflect.TypeOf(okta.LogGeographicalContext{}),
		reflect.TypeOf(okta.LogGeolocation{}), reflect.TypeOf(okta.LogDebugContext{}),
	} {
		for i := 0; i < rt.NumField(); i++ {
			if tag := strings.Split(rt.Field(i).Tag.Get("json"), ",")[0]; tag != "" && tag != "-" {
				known[tag] = true
			}
		}
	}
	// Fields Okta documents on System Log records that the SDK does not model: the top-level device object and
	// the nested device fields inside it, plus the inner geographicalContext on ipChain entries the SDK models
	// but our records also carry inside actor-less chains.
	extras := map[string]bool{"device": true, "name": true, "os_platform": true, "os_version": true,
		"managed": true, "registered": true, "device_integrator": true, "disk_encryption_type": true,
		"screen_lock_type": true, "jailbreak": true, "secure_hardware_present": true}
	c := core.NewCtx(11)
	evs := gen(c, 300)
	for _, sc := range (source{}).Scenarios() {
		evs = append(evs, sc.Gen(c, t0, "x-1")...)
	}
	evs = append(evs, ev(c, t0, nil, "system.test", "A system action", "system.test", nil, opts{})) // the system-actor path
	sawSystem := false
	for _, e := range evs {
		r := e.Record.(map[string]any)
		for k := range r {
			if !known[k] && !extras[k] {
				t.Errorf("field %q is neither in okta-sdk-golang LogEvent nor a documented extra", k)
			}
		}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var le okta.LogEvent
		if err := json.Unmarshal(b, &le); err != nil {
			t.Fatalf("record does not decode into LogEvent: %v\n%s", err, b)
		}
		if le.Uuid == "" || le.EventType == "" || le.Actor == nil || le.Client == nil || le.Outcome == nil ||
			le.Transaction == nil || le.AuthenticationContext == nil || le.SecurityContext == nil {
			t.Fatalf("typed fields lost: %s", b)
		}
		want := time.UnixMilli(int64(e.TS * 1000))
		if le.Published == nil || !le.Published.Equal(want) {
			t.Fatalf("published decodes to %v, want %v", le.Published, want)
		}
		pub, _ := r["published"].(string)
		if _, err := time.Parse("2006-01-02T15:04:05.000Z", pub); err != nil {
			t.Fatalf("published %q is not Okta's millisecond form: %v", pub, err)
		}
		if r["actor"].(map[string]any)["type"] == "SystemPrincipal" {
			sawSystem = true
		}
	}
	if !sawSystem {
		t.Fatal("no SystemPrincipal actor seen: the system-actor path is untested")
	}
}

func TestScenarios(t *testing.T) {
	c := core.NewCtx(9)
	for _, sc := range (source{}).Scenarios() {
		for i := 0; i < 6; i++ {
			evs := sc.Gen(c, t0, sc.Name+"-"+itoa(i))
			if len(evs) == 0 {
				t.Fatalf("%s: no events", sc.Name)
			}
			for _, e := range evs {
				if e.Label.Scenario != sc.Name || e.Label.Incident == nil || *e.Label.Incident != sc.Name+"-"+itoa(i) {
					t.Fatalf("%s: label carries scenario %q incident %v", sc.Name, e.Label.Scenario, e.Label.Incident)
				}
			}
			// The mutation scenarios open with a state change; the suspicious session is sign-ins only.
			if sc.Name != "okta_suspicious_session" {
				first := evs[0]
				if first.Label.Write == nil || !*first.Label.Write {
					t.Fatalf("%s: %s is a change and must be labelled write", sc.Name,
						first.Record.(map[string]any)["eventType"])
				}
			} else if len(evs[len(evs)-1].Label.Detections) != 2 {
				t.Fatalf("impossible-travel detections: %v", evs[len(evs)-1].Label.Detections)
			}
			if sc.Name == "okta_mfa_factor_reset" && (evs[2].Label.Write != nil && *evs[2].Label.Write) {
				t.Fatal("the closing sign-in is not a change")
			}
			if sc.Name == "okta_suspicious_session" {
				last := evs[len(evs)-1].Record.(map[string]any)
				if last["securityContext"].(map[string]any)["isProxy"] != true {
					t.Fatal("impossible-travel sign-in must come through a proxy")
				}
				if got := evs[len(evs)-1].Label.Detections; len(got) != 2 {
					t.Fatalf("impossible-travel detections: %v", got)
				}
				if evs[len(evs)-1].Record.(map[string]any)["client"].(map[string]any)["ipAddress"] ==
					evs[0].Record.(map[string]any)["client"].(map[string]any)["ipAddress"] {
					t.Fatal("the far sign-in must come from a different address")
				}
			}
			if sc.Name == "okta_user_deactivated" && len(evs) != 2 {
				t.Fatalf("deactivation is a deactivate plus a membership removal, got %d", len(evs))
			}
			if sc.Name == "okta_mfa_factor_reset" && len(evs) != 3 {
				t.Fatalf("MFA reset is reset, activate and a fresh sign-in, got %d", len(evs))
			}
		}
	}
}

func TestBaselineMix(t *testing.T) {
	c := core.NewCtx(7)
	kinds := map[string]int{}
	for i := 0; i < 400; i++ {
		kinds[gen(c, 1)[0].Record.(map[string]any)["eventType"].(string)]++
	}
	for _, want := range []string{"user.session.start", "user.authentication.sso", "app.oauth2.token.grant.access_token",
		"policy.evaluate_sign_on", "user.session.end"} {
		if kinds[want] == 0 {
			t.Fatalf("baseline never produced %s: %v", want, kinds)
		}
	}
	if kinds["user.authentication.sso"] < 50 || kinds["policy.evaluate_sign_on"] < 50 {
		t.Fatalf("baseline mix weights drifted: %v", kinds)
	}
}

func TestAttributionShapes(t *testing.T) {
	// Okta attributions name a person (kind person, confidence high) or the Okta system itself.
	c := core.NewCtx(5)
	for _, e := range gen(c, 50) {
		a := e.Label.Attribution
		if a.Kind != "person" || a.Confidence != "high" || !strings.HasSuffix(a.Value, "@example.com") {
			t.Fatalf("baseline attribution %+v", a)
		}
	}
	sys := ev(c, t0, nil, "system.test", "A system action", "system.test", nil, opts{})
	if sys.Label.Attribution.Kind != "okta_system" || sys.Label.Attribution.Value != "okta" {
		t.Fatalf("system attribution %+v", sys.Label.Attribution)
	}
	if sys.Record.(map[string]any)["device"] != nil {
		t.Fatal("a system event has no device and must carry the explicit null")
	}
}

func TestRetimeAndSession(t *testing.T) {
	c := core.NewCtx(3)
	p := c.World.ActivePeople[0]
	s := home(c, p)
	e := sessionStart(c, t0, p, opts{sess: &s})
	r := e.Record.(map[string]any)
	if r["published"] != core.ISOMillis(t0) {
		t.Fatalf("published %v", r["published"])
	}
	source{}.Retime(&e, t0+90, 90)
	if e.Record.(map[string]any)["published"] != core.ISOMillis(t0+90) {
		t.Fatal("published must follow the retime")
	}
	// The same session reused keeps one ip and one externalSessionId per sign-in, and away sessions are unmanaged.
	far := away(c, p, "198.51.100")
	if far.managed {
		t.Fatal("away sessions are unmanaged")
	}
}

func itoa(i int) string {
	return string(rune('0' + i))
}
