package okta

import (
	"bytes"
	"encoding/json"
	"fmt"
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

// Spec conformance, path-aware: every emitted JSON field must be a name okta-sdk-golang's LogEvent (and its
// nested types, the vendor types for the System Log) knows at the same place, except the documented extras,
// and every record must decode into LogEvent with unknown fields rejected. Three names are allow-listed by
// path because the SDK lags the current okta-management-openapi-spec, not because our records are wrong:
// the top-level `device` object (absent from the spec's LogEvent schema, but present in the spec's ListLogs
// example together with a LogDevice schema), `actor.detailEntry` (the spec's LogActor has detailEntry where
// the SDK still has `detail`), and `authenticationContext.rootSessionId` (in the spec's ListLogs example,
// absent from the SDK type). published is Okta's millisecond ISO 8601 form (2024-08-13T15:58:20.353Z).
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
	// Paths the SDK does not model but the spec's example and schemas do. Subtree paths cover everything
	// under them: the device object's fields are snake_case per the spec example, and debugData is
	// explicitly "not a data contract" in the spec, so its keys are ours to choose sensibly.
	extraTree := map[string]bool{"device": true, "debugContext.debugData": true}
	extraLeaf := map[string]bool{"authenticationContext.rootSessionId": true, "actor.detailEntry": true}
	check := func(path string, key string) error {
		parts := strings.Split(path, ".")
		for i := range parts {
			if extraTree[strings.Join(parts[:i+1], ".")] {
				return nil
			}
		}
		if extraLeaf[path+"."+key] || extraLeaf[path] && key == "" {
			return nil
		}
		if known[key] {
			return nil
		}
		return fmt.Errorf("field %q at %s is neither in okta-sdk-golang LogEvent nor a documented extra", key, path)
	}
	var walk func(m map[string]any, path string) error
	walk = func(m map[string]any, path string) error {
		for k, v := range m {
			p := k
			if path != "" {
				p = path + "." + k
			}
			if err := check(path, k); err != nil {
				return err
			}
			if sub, ok := v.(map[string]any); ok {
				if err := walk(sub, p); err != nil {
					return err
				}
			}
		}
		return nil
	}
	// strip removes exactly the allow-listed paths so a strict decode can judge everything else.
	strip := func(m map[string]any) {
		delete(m, "device")
		if a, ok := m["actor"].(map[string]any); ok {
			delete(a, "detailEntry")
		}
		if ac, ok := m["authenticationContext"].(map[string]any); ok {
			delete(ac, "rootSessionId")
		}
	}
	c := core.NewCtx(11)
	evs := gen(c, 300)
	for _, sc := range (source{}).Scenarios() {
		evs = append(evs, sc.Gen(c, t0, "x-1")...)
	}
	evs = append(evs, ev(c, t0, nil, "system.test", "A system action", "system.test", nil, opts{})) // the system-actor path
	sawSystem := false
	for _, e := range evs {
		r := e.Record.(map[string]any)
		if err := walk(r, ""); err != nil {
			t.Error(err)
		}
		strip(r)
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var le okta.LogEvent
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&le); err != nil {
			t.Fatalf("record does not decode strictly into LogEvent: %v\n%s", err, b)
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

// Sessions: every event of one sign-in shares externalSessionId and rootSessionId (the spec says future
// events of a sign-in share the id; the example carries the same value in both), a baseline person keeps one
// id across events, and the events of a scenario share the session they belong to.
func TestSessionCorrelation(t *testing.T) {
	c := core.NewCtx(6)
	p := c.World.ActivePeople[0]
	s := home(c, p)
	ids := map[string]bool{}
	for i := 0; i < 5; i++ {
		e := sessionStart(c, t0+float64(i), p, opts{sess: &s})
		ac := e.Record.(map[string]any)["authenticationContext"].(map[string]any)
		ids[ac["externalSessionId"].(string)] = true
		if ac["rootSessionId"] != ac["externalSessionId"] {
			t.Fatalf("rootSessionId %v must match externalSessionId %v", ac["rootSessionId"], ac["externalSessionId"])
		}
	}
	if len(ids) != 1 {
		t.Fatalf("one session must carry one id, got %v", ids)
	}
	prov := sessionStart(c, t0+5, p, opts{})
	if prov.Record.(map[string]any)["authenticationContext"].(map[string]any)["authenticationProvider"] != "OKTA_AUTHENTICATION_PROVIDER" {
		t.Fatal("sign-in session events name the Okta provider")
	}
	tok := oauthToken(c, t0, p, appList[0], "access_token", opts{})
	if tok.Record.(map[string]any)["authenticationContext"].(map[string]any)["authenticationProvider"] != nil {
		t.Fatal("a token grant is not an Okta-provider authentication; the field must be null")
	}
	sys := ev(c, t0, nil, "system.test", "A system action", "system.test", nil, opts{})
	ac := sys.Record.(map[string]any)["authenticationContext"].(map[string]any)
	if ac["authenticationProvider"] != nil || ac["rootSessionId"] != nil {
		t.Fatalf("a system event has no provider and no user session: %v", ac)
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
