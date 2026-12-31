package aws

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

const end = 1_793_491_200.0 // 2026-11-01T00:00:00Z

// run generates n AWS events with every AWS scenario `per` times, through the real engine.
func run(t testing.TB, n int, seed int64, per int) []sdk.Ev {
	t.Helper()
	plan := sdktest.Plan{Count: n, Start: end - 3*86400, End: end, Mix: []sdktest.Weighted{{Name: "aws", Weight: 1}},
		Scenarios: append(sdktest.Selectable(map[string]bool{"aws": true}), optIn()...), PerScenario: per}
	it, err := sdktest.Generate(sdktest.Ctx(seed), plan)
	if err != nil {
		t.Fatal(err)
	}
	var out []sdk.Ev
	for _, e := range it {
		if !e.NoEvent { // a call rejected for a dead key: a label, no record
			out = append(out, *e)
		}
	}
	return out
}

// optIn names the source's opt-in scenarios (the change stories), which --scenarios all leaves out, so every
// test that checks generated records checks theirs too.
func optIn() []string {
	var out []string
	for _, sc := range (source{}).Scenarios() {
		if sc.OptIn {
			out = append(out, sc.Name)
		}
	}
	return out
}

func rec(e sdk.Ev) map[string]any { return e.Record.(map[string]any) }

func ident(e sdk.Ev) map[string]any { return rec(e)["userIdentity"].(map[string]any) }

func str0(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func creds(e sdk.Ev) map[string]any {
	r, _ := rec(e)["responseElements"].(map[string]any)
	c, _ := r["credentials"].(map[string]any)
	return c
}

func issuerName(e sdk.Ev) string {
	sc, _ := ident(e)["sessionContext"].(map[string]any)
	si, _ := sc["sessionIssuer"].(map[string]any)
	return str0(si, "userName")
}

func byScenario(evs []sdk.Ev) map[string][]sdk.Ev {
	m := map[string][]sdk.Ev{}
	for _, e := range evs {
		m[e.Label.Scenario] = append(m[e.Label.Scenario], e)
	}
	return m
}

func writes(evs []sdk.Ev) []sdk.Ev {
	var out []sdk.Ev
	for _, e := range evs {
		if *e.Label.Write {
			out = append(out, e)
		}
	}
	return out
}

func TestSourceContract(t *testing.T) {
	s := source{}
	sdktest.AssertSourcePlain(t, s)
	if s.Name() != "aws" || s.Kind() != "aws.cloudtrail" {
		t.Fatal("identity of the source changed")
	}
	if _, ok := sdk.SourceByName("aws"); !ok {
		t.Fatal("source must register itself")
	}
	if got := len(s.Scenarios()); got != 26 {
		t.Fatalf("%d scenarios, want 26 (19, and 7 opt-in: 5 change stories, ci_gitlab_oidc_deploy and posture_drift)", got)
	}
	c := sdktest.Ctx(1)
	for _, sc := range s.Scenarios() {
		evs := sdk.GenerateIncident(c, sc, end, sc.Name+"-1")
		for i, e := range evs {
			if i > 0 && e.TS < evs[0].TS {
				t.Fatalf("%s: first event must be the earliest", sc.Name)
			}
			if e.NoEvent { // a rejected call: a label naming the incident, no record
				if e.Label.Incident == nil || *e.Label.Incident != sc.Name+"-1" || e.Label.NoEvent.Reason != sdk.ReasonAuthRejected {
					t.Fatalf("%s: rejected call label %+v", sc.Name, e.Label)
				}
				continue
			}
			l := e.Label
			if l.Scenario != sc.Name || *l.Incident != sc.Name+"-1" || *l.EventID != rec(e)["eventID"] {
				t.Fatalf("%s: label does not describe its event: %+v", sc.Name, l)
			}
			if l.Clickops && !*l.Write || l.ActorIsPlatform && len(l.Detections) > 0 {
				t.Fatalf("%s: inconsistent label %+v", sc.Name, l)
			}
		}
		for _, d := range sc.Detections {
			found := false
			for _, e := range evs {
				for _, got := range e.Label.Detections {
					found = found || got == d
				}
			}
			if !found {
				t.Errorf("%s: declared detection %s is on no event", sc.Name, d)
			}
		}
	}
}

func TestDeterministic(t *testing.T) {
	a, b := run(t, 3000, 9, 2), run(t, 3000, 9, 2)
	for i := range a {
		x, _ := json.Marshal(a[i])
		y, _ := json.Marshal(b[i])
		if string(x) != string(y) {
			t.Fatalf("event %d differs between two runs with one seed", i)
		}
	}
}

func TestRecordShape(t *testing.T) {
	for _, e := range run(t, 8000, 1, 1) {
		r := rec(e)
		for _, k := range []string{"eventVersion", "userIdentity", "eventTime", "eventSource", "eventName", "awsRegion", "eventID", "readOnly", "eventType", "recipientAccountId"} {
			if _, ok := r[k]; !ok {
				t.Fatalf("%v lacks %s", r["eventName"], k)
			}
		}
		if r["eventVersion"] != "1.11" {
			t.Fatalf("eventVersion %v", r["eventVersion"])
		}
		if a := r["recipientAccountId"]; a != "111111111111" && a != "222222222222" {
			t.Fatalf("account %v", a)
		}
		if e.Account != r["recipientAccountId"] || e.Region != r["awsRegion"] {
			t.Fatalf("Ev account/region do not match the record")
		}
	}
}

func TestGlobalServicesInUSEast1(t *testing.T) {
	for _, e := range run(t, 8000, 1, 2) {
		switch rec(e)["eventSource"] {
		case "iam.amazonaws.com", "signin.amazonaws.com", "sts.amazonaws.com":
			if rec(e)["awsRegion"] != "us-east-1" {
				t.Fatalf("%v in %v", rec(e)["eventName"], rec(e)["awsRegion"])
			}
		}
	}
}

func TestCICallsFollowTheirOIDCSession(t *testing.T) {
	keys, orphans, linked := map[string]bool{}, 0, 0
	for _, e := range run(t, 8000, 1, 3) {
		r := rec(e)
		if r["eventName"] == "AssumeRoleWithWebIdentity" {
			keys[str0(creds(e), "accessKeyId")] = true
			// GitHub's plain or immutable subject, or GitLab's project_path subject (ci_gitlab_oidc_deploy).
			if u := str0(ident(e), "userName"); !strings.HasPrefix(u, "repo:example-org/") && !strings.HasPrefix(u, "repo:example-org@") &&
				!strings.HasPrefix(u, "project_path:example-org/") {
				t.Fatalf("OIDC subject %v", ident(e)["userName"])
			}
			continue
		}
		sc, _ := ident(e)["sessionContext"].(map[string]any)
		if _, ok := sc["webIdFederationData"]; ok {
			linked++
			if !keys[str0(ident(e), "accessKeyId")] {
				orphans++
			}
		}
	}
	if orphans != 0 || linked == 0 {
		t.Fatalf("%d of %d CI calls have no AssumeRoleWithWebIdentity before them", orphans, linked)
	}
}

func TestLabelsMatchIdentity(t *testing.T) {
	for _, e := range run(t, 8000, 1, 2) {
		id, att := ident(e), e.Label.Attribution
		if arn := str0(id, "arn"); strings.Contains(arn, "AWSReservedSSO_") {
			if att.Kind != "person" || att.Confidence != "high" || !strings.HasSuffix(arn, att.Value) {
				t.Fatalf("SSO label %+v for %s", att, arn)
			}
		}
		_, console := rec(e)["sessionCredentialFromConsole"]
		if e.Label.Clickops && rec(e)["sessionCredentialFromConsole"] != "true" {
			t.Fatalf("clickops without the console flag: %v", rec(e)["eventName"])
		}
		if _, has := rec(e)["tlsDetails"]; console && has {
			t.Fatalf("console event %v has tlsDetails", rec(e)["eventName"])
		}
	}
}

func TestNoRealLookingSecrets(t *testing.T) {
	for _, e := range run(t, 8000, 1, 3) {
		if k := str0(ident(e), "accessKeyId"); k != "" && !strings.Contains(k, "EXAMPLE") {
			t.Fatalf("access key %s lacks the EXAMPLE marker", k)
		}
		if c := creds(e); c != nil {
			if !strings.Contains(str0(c, "accessKeyId"), "EXAMPLE") {
				t.Fatalf("minted key %v lacks the EXAMPLE marker", c["accessKeyId"])
			}
			if tok := str0(c, "sessionToken"); tok != "" && !strings.HasPrefix(tok, "EXAMPLE") {
				t.Fatalf("session token %s lacks the EXAMPLE marker", tok)
			}
		}
	}
}

func TestClickopsAndConsole(t *testing.T) {
	evs := byScenario(run(t, 4000, 2, 3))["clickops_managed_resource"]
	if len(evs) == 0 {
		t.Fatal("no clickops events")
	}
	var clicks int
	for _, e := range evs {
		if rec(e)["eventType"] == "AwsConsoleSignIn" {
			continue // sign-ins carry tlsDetails and no flag: see TestConsoleTLSDetailsMatchRealRecords
		}
		if rec(e)["sessionCredentialFromConsole"] != "true" {
			t.Fatal("console session without the flag")
		}
		if _, has := rec(e)["tlsDetails"]; has {
			t.Fatal("console session with tlsDetails")
		}
		if e.Label.Clickops {
			clicks++
			if *e.Label.PlannedInCode || len(e.Label.Detections) != 2 {
				t.Fatalf("clickops label %+v", e.Label)
			}
		}
	}
	if clicks != 3 {
		t.Fatalf("%d clickops writes, want one per incident", clicks)
	}
}

func TestChainedCallsTraceBackToAssumeRoleResponses(t *testing.T) {
	evs := run(t, 6000, 1, 3)
	issued := map[string]sdk.Ev{} // access key -> the AssumeRole record whose response minted it
	for _, e := range evs {
		if rec(e)["eventName"] == "AssumeRole" {
			issued[str0(creds(e), "accessKeyId")] = e
		}
	}
	w := writes(byScenario(evs)["role_chaining"])
	if len(w) == 0 {
		t.Fatal("no role chaining writes")
	}
	for _, e := range w {
		if issuerName(e) != chainRoleB {
			t.Fatalf("issuer %s", issuerName(e))
		}
		hop2 := issued[str0(ident(e), "accessKeyId")] // role B's key comes from the second AssumeRole...
		resp := rec(hop2)["responseElements"].(map[string]any)["assumedRoleUser"].(map[string]any)
		if resp["arn"] != ident(e)["arn"] {
			t.Fatal("hop 2 does not mint this session")
		}
		if issuerName(hop2) != chainRoleA { // ...made with role A's session...
			t.Fatalf("hop 2 caller issuer %s", issuerName(hop2))
		}
		hop1 := issued[str0(ident(hop2), "accessKeyId")] // ...whose key comes from the first, made by the SSO person.
		arn := str0(ident(hop1), "arn")
		att := e.Label.Attribution
		if !strings.Contains(arn, "AWSReservedSSO_") || att.Kind != "person" || att.Confidence != "medium" || !strings.HasSuffix(arn, att.Value) {
			t.Fatalf("chain start %s, label %+v", arn, att)
		}
		if !slices.Equal(att.Via, []string{"role/ops-entry-role", "role/ops-deploy-role"}) {
			t.Fatalf("via %q", att.Via)
		}
	}
	for _, e := range byScenario(evs)["role_chaining"] {
		if rec(e)["eventName"] == "AssumeRole" && strings.Contains(str0(ident(e), "arn"), "AWSReservedSSO_") {
			if a := e.Label.Attribution; a.Kind != "person" || a.Confidence != "high" || !strings.HasSuffix(str0(ident(e), "arn"), a.Value) {
				t.Fatalf("SSO hop label %+v", a)
			}
			return
		}
	}
	t.Fatal("no SSO hop")
}

func TestCrossAccountIdentityAccountDiffersFromRecipient(t *testing.T) {
	evs := byScenario(run(t, 6000, 1, 3))["cross_account_role"]
	w := writes(evs)
	if len(w) == 0 {
		t.Fatal("no cross-account writes")
	}
	for _, e := range evs {
		id := ident(e)
		if id["type"] == "AssumedRole" && !strings.Contains(str0(id, "arn"), "AWSReservedSSO_") && id["accountId"] != "222222222222" {
			t.Fatalf("role identity in %v", id["accountId"])
		}
	}
	for _, e := range w {
		if rec(e)["recipientAccountId"] != "111111111111" || ident(e)["accountId"] == rec(e)["recipientAccountId"] {
			t.Fatalf("write in %v by %v", rec(e)["recipientAccountId"], ident(e)["accountId"])
		}
	}
	for _, e := range evs {
		if rec(e)["eventName"] == "AssumeRole" {
			if rec(e)["recipientAccountId"] != "222222222222" || ident(e)["accountId"] != "111111111111" {
				t.Fatal("AssumeRole accounts")
			}
			return
		}
	}
	t.Fatal("no AssumeRole")
}

func TestSAMLSessionLinksAndNamesEmail(t *testing.T) {
	evs := byScenario(run(t, 6000, 1, 3))["saml_federation"]
	n := 0
	for _, a := range evs {
		if rec(a)["eventName"] != "AssumeRoleWithSAML" {
			continue
		}
		n++
		if ident(a)["type"] != "SAMLUser" {
			t.Fatal("caller type")
		}
		k, uses := str0(creds(a), "accessKeyId"), 0
		for _, e := range writes(evs) {
			if str0(ident(e), "accessKeyId") == k {
				uses++
				if !strings.HasSuffix(str0(ident(e), "arn"), "@example.com") || e.Label.Attribution.Value != ident(a)["userName"] {
					t.Fatalf("session %v label %+v", ident(e)["arn"], e.Label.Attribution)
				}
			}
		}
		if uses == 0 {
			t.Fatal("SAML session never used")
		}
	}
	if n == 0 {
		t.Fatal("no AssumeRoleWithSAML")
	}
}

func TestFederationTokenAndMFASessionLinkToTheirIssuer(t *testing.T) {
	by := byScenario(run(t, 6000, 1, 3))
	for _, c := range []struct{ scenario, event, typ string }{
		{"federation_token", "GetFederationToken", "FederatedUser"}, {"console_session_mfa", "GetSessionToken", "IAMUser"}} {
		keys := map[string]bool{}
		for _, e := range by[c.scenario] {
			if rec(e)["eventName"] == c.event {
				keys[str0(creds(e), "accessKeyId")] = true
			}
		}
		w := writes(by[c.scenario])
		if len(keys) == 0 || len(w) == 0 {
			t.Fatalf("%s: %d keys, %d writes", c.scenario, len(keys), len(w))
		}
		for _, e := range w {
			if ident(e)["type"] != c.typ || !keys[str0(ident(e), "accessKeyId")] {
				t.Fatalf("%s: write by %v", c.scenario, ident(e))
			}
			if a := e.Label.Attribution; a.Kind != "person" || a.Confidence != "low" {
				t.Fatalf("%s: %+v", c.scenario, a)
			}
		}
	}
}

func TestConsoleMFASessionIsClickopsWithMFAFlag(t *testing.T) {
	w := writes(byScenario(run(t, 6000, 1, 3))["console_session_mfa"])
	if len(w) == 0 {
		t.Fatal("no writes")
	}
	for _, e := range w {
		sc := ident(e)["sessionContext"].(map[string]any)["attributes"].(map[string]any)
		if sc["mfaAuthenticated"] != "true" || rec(e)["sessionCredentialFromConsole"] != "true" || !e.Label.Clickops {
			t.Fatalf("%v clickops=%v", sc, e.Label.Clickops)
		}
	}
}

func TestUsernameSessionIsNotAttributed(t *testing.T) {
	w := writes(byScenario(run(t, 6000, 1, 3))["username_session"])
	if len(w) == 0 {
		t.Fatal("no writes")
	}
	for _, e := range w {
		arn := str0(ident(e), "arn")
		name := arn[strings.LastIndex(arn, "/")+1:]
		a := e.Label.Attribution
		if strings.Contains(arn, "@") || a.Kind != "none" || a.Confidence != "none" || a.Value != "" || a.SessionName != name {
			t.Fatalf("%s: %+v", arn, a)
		}
	}
}

func TestAmbiguousIAMUserIsNeverGuessed(t *testing.T) {
	w := writes(byScenario(run(t, 6000, 1, 3))["ambiguous_iam_user"])
	if len(w) == 0 {
		t.Fatal("no writes")
	}
	for _, e := range w {
		a := e.Label.Attribution
		if a.Kind != "none" || a.Value != "" || a.Confidence != "none" || !slices.Equal(a.AmbiguousBetween, []string{"wei.chen-ops", "cwei-admin"}) || !slices.Contains(a.AmbiguousBetween, str0(ident(e), "userName")) {
			t.Fatalf("%+v", a)
		}
	}
}

func TestPlatformUnattributedOffboardedAndRoot(t *testing.T) {
	by := byScenario(run(t, 6000, 1, 3))
	for _, e := range by["platform_remediation"] {
		if !e.Label.ActorIsPlatform || len(e.Label.Detections) != 0 || e.Label.Attribution.Kind != "platform" {
			t.Fatalf("%+v", e.Label)
		}
	}
	for _, e := range writes(by["unattributed_change"]) {
		if e.Label.Attribution.Kind != "none" || e.Label.Attribution.Value != "" {
			t.Fatalf("%+v", e.Label.Attribution)
		}
	}
	for _, e := range writes(by["offboarded_user_active"]) {
		if e.Label.Attribution.Value != "mateo.rossi@example.com" || e.Label.Attribution.Confidence != "low" {
			t.Fatalf("%+v", e.Label.Attribution)
		}
	}
	for _, e := range by["root_account_used"] {
		if ident(e)["type"] != "Root" || len(e.Label.Detections) != 1 {
			t.Fatalf("%v %+v", ident(e), e.Label)
		}
	}
	if n := len(by["change_burst"]); n != 3*41 {
		t.Fatalf("%d burst events", n)
	}
}

func TestTechniques(t *testing.T) {
	known := map[string]bool{"aws.exposure.public-bucket": true, "aws.defense-evasion.cloudtrail-stop": true,
		"aws.defense-evasion.cloudtrail-delete": true, "aws.persistence.iam-create-admin-user": true}
	for _, sc := range (source{}).Scenarios() {
		if sc.Stratus != "" && !known[sc.Stratus] {
			t.Errorf("%s: unknown Stratus id %s", sc.Name, sc.Stratus)
		}
	}
	seenDelete, seenStop := false, false
	for seed := int64(1); seed <= 5; seed++ {
		for _, e := range run(t, 3000, seed, 3) {
			l := e.Label
			sc, _ := sdk.ScenarioByName(l.Scenario)
			if sc.Name == "" {
				if l.Technique != nil {
					t.Fatal("baseline carries a technique")
				}
				continue
			}
			want := sc.Stratus
			switch {
			case sc.Name == "cloudtrail_logging_disabled" && rec(e)["eventName"] == "DeleteTrail":
				want, seenDelete = "aws.defense-evasion.cloudtrail-delete", true
			case sc.Name == "cloudtrail_logging_disabled":
				seenStop = true
			}
			if sc.Stratus == "" && sc.Attack == "" {
				if l.Technique != nil {
					t.Fatalf("%s: unexpected technique", sc.Name)
				}
				continue
			}
			if l.Technique == nil || l.Technique.Stratus != want || l.Technique.Attack != sc.Attack {
				t.Fatalf("%s: technique %+v, want stratus %q attack %q", sc.Name, l.Technique, want, sc.Attack)
			}
		}
	}
	if !seenDelete || !seenStop {
		t.Fatalf("both StopLogging and DeleteTrail must occur: stop=%v delete=%v", seenStop, seenDelete)
	}
}

func TestRetimeKeepsSessionTimesConsistent(t *testing.T) {
	c := sdktest.Ctx(3)
	for _, sc := range (source{}).Scenarios() {
		for _, e := range sdk.GenerateIncident(c, sc, end-86400, sc.Name+"-1") {
			if e.NoEvent {
				continue
			}
			old := e.TS
			(source{}).Retime(&e, old+1000, 1000)
			r := rec(e)
			if r["eventTime"] != sdk.ISO(old+1000, false) {
				t.Fatalf("%s: eventTime", sc.Name)
			}
			sc, _ := ident(e)["sessionContext"].(map[string]any)
			attrs, _ := sc["attributes"].(map[string]any)
			if created := str0(attrs, "creationDate"); created > str0(r, "eventTime") {
				t.Fatalf("session created %s after the call %s", created, r["eventTime"])
			}
			if cr := creds(e); cr != nil && str0(cr, "expiration") != sdk.ISO(old+1000+3600, false) {
				t.Fatalf("expiration %v", cr["expiration"])
			}
		}
	}
	// Incident events of one session do not share identity maps: retiming one must not move another.
	evs := scCIApply(c, sdk.Slot{At: end, Until: end + 60, Scale: 1, Incident: "x-1"}, nil)
	a, b := ident(evs[1]), ident(evs[2])
	(source{}).Retime(&evs[1], evs[1].TS+500, 500)
	if str0(sub(sub(a, "sessionContext"), "attributes"), "creationDate") == str0(sub(sub(b, "sessionContext"), "attributes"), "creationDate") {
		t.Fatal("events of one session share an identity map")
	}
}

func TestRenderFormats(t *testing.T) {
	c := sdktest.Ctx(1)
	var s sdk.Renderer = source{}
	seen := map[string]bool{}
	for _, e := range run(t, 3000, 1, 1) {
		if got := s.Render(c, &e, "raw"); got == nil || rec(e)["eventID"] != got.(map[string]any)["eventID"] {
			t.Fatal("raw must return the record")
		}
		if got := s.Render(c, &e, "something-else"); got.(map[string]any)["eventID"] != rec(e)["eventID"] {
			t.Fatal("unknown formats return the record")
		}
		eb := s.Render(c, &e, "eventbridge").(map[string]any)
		src := "aws." + strings.Split(rec(e)["eventSource"].(string), ".")[0]
		if eb["source"] != src || eb["account"] != rec(e)["recipientAccountId"] || eb["detail"].(map[string]any)["eventID"] != rec(e)["eventID"] || eb["version"] != "0" {
			t.Fatalf("envelope %v", eb)
		}
		dt := "AWS API Call via CloudTrail"
		if rec(e)["eventType"] == "AwsConsoleSignIn" {
			dt = "AWS Console Sign In via CloudTrail"
		}
		seen[dt] = true
		if eb["detail-type"] != dt {
			t.Fatalf("detail-type %v", eb["detail-type"])
		}
		item := s.Render(c, &e, "lookup").(map[string]any)
		var inner map[string]any
		if err := json.Unmarshal([]byte(item["CloudTrailEvent"].(string)), &inner); err != nil || inner["eventID"] != item["EventId"] || item["EventName"] != rec(e)["eventName"] {
			t.Fatalf("lookup item %v: %v", item, err)
		}
		if item["Username"] == "" {
			t.Fatalf("no Username for %v", ident(e))
		}
		if item["ReadOnly"] != "true" && item["ReadOnly"] != "false" {
			t.Fatal(item["ReadOnly"])
		}
		sdktest.AssertPlainJSON(t, sdk.Ev{Record: item, Source: Kind})
		sdktest.AssertPlainJSON(t, sdk.Ev{Record: eb, Source: Kind})
	}
	if len(seen) != 2 {
		t.Fatalf("both detail types must occur: %v", seen)
	}
}

func TestLookupUsername(t *testing.T) {
	cases := []struct {
		ident map[string]any
		want  string
	}{
		{map[string]any{"userName": "priya.sharma"}, "priya.sharma"},
		{map[string]any{"arn": "arn:aws:sts::1:assumed-role/r/arjun.mehta@example.com"}, "arjun.mehta@example.com"},
		{map[string]any{"arn": "arn:aws:iam::1:root"}, "arn:aws:iam::1:root"},
		{map[string]any{"invokedBy": "config.amazonaws.com"}, "config.amazonaws.com"},
		{map[string]any{"type": "AWSAccount", "principalId": "", "accountId": "anonymous"}, "anonymous"},
	}
	for _, c := range cases {
		got := lookupItem(map[string]any{"userIdentity": c.ident, "readOnly": true})["Username"]
		if got != c.want {
			t.Errorf("%v: %v, want %v", c.ident, got, c.want)
		}
	}
	// HTML characters stay as written in the embedded CloudTrail JSON.
	item := lookupItem(map[string]any{"userIdentity": map[string]any{}, "userAgent": "a&b<c>"})
	if !strings.Contains(item["CloudTrailEvent"].(string), "a&b<c>") {
		t.Fatal(item["CloudTrailEvent"])
	}
}

func TestBaselineMix(t *testing.T) {
	c := sdktest.Ctx(1)
	s := source{}
	writesN, reads, errs, names := 0, 0, 0, map[string]bool{}
	for i := 0; i < 20000; i++ {
		e := s.Baseline(c, end+float64(i)*30) // a week: writes follow the clock, so the slots must span days
		if e.Label.Scenario != "baseline" || e.Label.Incident != nil || e.Label.Technique != nil {
			t.Fatalf("baseline label %+v", e.Label)
		}
		names[rec(e)["eventName"].(string)] = true
		switch {
		case rec(e)["errorCode"] != nil:
			errs++
			if rec(e)["responseElements"] != nil && e.Label.Lookalike != "api_run" { // an API run keeps the response its capture logged
				t.Fatal("failed call with a response")
			}
		case *e.Label.Write:
			writesN++
		default:
			reads++
		}
	}
	// Planned work (deploys, hand changes and the API runs) takes at most its share of the slots, so at least
	// 85% of the baseline is reads.
	if reads < 17000 || writesN < 40 || writesN > 900 || errs == 0 {
		t.Fatalf("mix: %d reads, %d writes, %d errors", reads, writesN, errs)
	}
	for _, want := range []string{"AssumeRoleWithWebIdentity", "ConsoleLogin", "DescribeInstances", "GetSecretValue", "PutParameter"} {
		if !names[want] {
			t.Errorf("baseline never produced %s", want)
		}
	}
}

func TestOpForCoversEveryKind(t *testing.T) {
	c := sdktest.Ctx(1)
	names := map[string]bool{}
	for _, r := range c.World.Resources {
		if _, ok := resType[r.Kind]; !ok {
			continue
		}
		for i := 0; i < 20; i++ {
			names[opFor(c, r).name] = true
		}
	}
	for _, want := range []string{"PutBucketTagging", "PutBucketVersioning", "PutBucketLifecycle", "AuthorizeSecurityGroupIngress",
		"RevokeSecurityGroupIngress", "AttachRolePolicy", "PutRolePolicy", "UpdateFunctionCode20150331v2",
		"UpdateFunctionConfiguration20150331v2", "PutParameter", "CreateTags", "ModifyInstanceAttribute"} {
		if !names[want] {
			t.Errorf("no resource produced %s", want)
		}
	}
	trail := c.World.Res("aws_cloudtrail", sdk.Query{})
	if o := opFor(c, trail[0]); o.name != "UpdateTrail" {
		t.Fatalf("trail op %s", o.name)
	}
}

func TestLiveCISessionsArePruned(t *testing.T) {
	c := sdktest.Ctx(1)
	st := state(c)
	for i := 0; i < 200; i++ {
		st.live = append(st.live, liveSession{prod(c), &Actor{}, end + float64(i)})
	}
	if a := liveCI(c, end+10, prod(c)); a == nil {
		t.Fatal("no live session found")
	}
	if a := liveCI(c, end+4000, prod(c)); a != nil || len(st.live) != 0 {
		t.Fatalf("expired sessions kept: %d", len(st.live))
	}
}

// The attribution JSON is what the module under test is scored against, so its keys and JSON types are a contract.
// testdata/attribution_shapes.json pins, per scenario, every allowed shape (key:type pairs). Changing the
// label schema means changing this file in the same PR, on purpose.
func TestAttributionJSONMatchesPinnedShapes(t *testing.T) {
	var want map[string][]string
	b, err := os.ReadFile(filepath.Join("testdata", "attribution_shapes.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]bool{}
	for _, e := range run(t, 6000, 5, 3) {
		raw, err := json.Marshal(e.Label.Attribution)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		var shape []string
		for k, v := range m {
			typ := "string"
			switch v.(type) {
			case nil:
				typ = "null"
			case []any:
				typ = "array"
			}
			shape = append(shape, k+":"+typ)
		}
		sort.Strings(shape)
		if got[e.Label.Scenario] == nil {
			got[e.Label.Scenario] = map[string]bool{}
		}
		got[e.Label.Scenario][strings.Join(shape, ",")] = true
	}
	for sc, shapes := range want {
		var have []string
		for s := range got[sc] {
			have = append(have, s)
		}
		sort.Strings(have)
		if !slices.Equal(have, shapes) {
			t.Errorf("%s: attribution shapes %v, pinned %v", sc, have, shapes)
		}
	}
	for sc := range got {
		if _, ok := want[sc]; !ok {
			t.Errorf("scenario %s has no pinned attribution shapes", sc)
		}
	}
}

// Every session record says when its session began, and never after the call.
func TestEverySessionHasACreationDate(t *testing.T) {
	sessions := 0
	for _, e := range run(t, 8000, 1, 3) {
		attrs := sub(sub(ident(e), "sessionContext"), "attributes")
		if attrs == nil {
			continue
		}
		sessions++
		created := str0(attrs, "creationDate")
		if _, err := sdk.ParseISO(created); err != nil {
			t.Fatalf("%v: creationDate %q: %v", rec(e)["eventName"], created, err)
		}
		if created > str0(rec(e), "eventTime") {
			t.Fatalf("%v: session created %s after the call %s", rec(e)["eventName"], created, rec(e)["eventTime"])
		}
	}
	if sessions == 0 {
		t.Fatal("no session records")
	}
}

// TestConsoleTLSDetailsMatchRealRecords pins tlsDetails to the evidence: AWS's record-contents page says an event
// with sessionCredentialFromConsole=true carries tlsDetails only when an external client made the call, and its
// sign-in examples all carry tlsDetails with a signin.aws.amazon.com host and no sessionCredentialFromConsole.
// The shapes corpus agrees for API calls: 14 of its 17 flagged records have no tlsDetails (console_flag).
func TestConsoleTLSDetailsMatchRealRecords(t *testing.T) {
	var logins, consoleCalls int
	for _, e := range run(t, 8000, 1, 3) {
		r := rec(e)
		tls, has := r["tlsDetails"].(map[string]any)
		switch r["eventType"] {
		case "AwsConsoleSignIn":
			logins++
			if !has || tls["clientProvidedHostHeader"] != "signin.aws.amazon.com" ||
				tls["tlsVersion"] != "TLSv1.3" || tls["cipherSuite"] != "TLS_AES_128_GCM_SHA256" {
				t.Fatalf("sign-in %v tlsDetails %v", r["eventName"], r["tlsDetails"])
			}
			if _, flagged := r["sessionCredentialFromConsole"]; flagged {
				t.Fatalf("sign-in %v carries sessionCredentialFromConsole", r["eventName"])
			}
		default:
			if r["sessionCredentialFromConsole"] == "true" {
				consoleCalls++
				if has {
					t.Fatalf("console API call %v has tlsDetails", r["eventName"])
				}
			}
		}
	}
	if logins == 0 || consoleCalls == 0 {
		t.Fatalf("no coverage: %d sign-ins, %d console calls", logins, consoleCalls)
	}
}

// An Auto Scaling scale-out is logged: RunInstances through the service-linked role, invokedBy and the calling
// service as source address and user agent, and no tlsDetails (CloudTrail "record contents" and "userIdentity
// element"; see AutoScaling). It is baseline traffic, not a NoEvent.
func TestAutoScalingScaleOutIsBaseline(t *testing.T) {
	n := 0
	for _, e := range run(t, 20000, 3, 1) {
		r := rec(e)
		id := ident(e)
		if id["invokedBy"] != "autoscaling.amazonaws.com" || r["eventSource"] != "ec2.amazonaws.com" || r["readOnly"] == true {
			continue
		}
		n++
		sc, _ := id["sessionContext"].(map[string]any)
		si, _ := sc["sessionIssuer"].(map[string]any)
		if r["eventName"] != "RunInstances" || id["type"] != "AssumedRole" || si["type"] != "Role" || si["userName"] != "AWSServiceRoleForAutoScaling" ||
			!strings.HasPrefix(str0(si, "arn"), "arn:aws:iam::"+str0(r, "recipientAccountId")+":role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling") ||
			!strings.HasSuffix(str0(id, "arn"), ":assumed-role/AWSServiceRoleForAutoScaling/AutoScaling") {
			t.Fatalf("identity %v", id)
		}
		if r["sourceIPAddress"] != "autoscaling.amazonaws.com" || r["userAgent"] != "autoscaling.amazonaws.com" {
			t.Fatalf("source %v agent %v", r["sourceIPAddress"], r["userAgent"])
		}
		if _, ok := r["tlsDetails"]; ok {
			t.Fatal("a call made by an AWS service has no tlsDetails")
		}
		items := r["requestParameters"].(map[string]any)["instancesSet"].(map[string]any)["items"].([]any)
		out := r["responseElements"].(map[string]any)["instancesSet"].(map[string]any)["items"].([]any)
		if len(items) != 1 || len(out) != 1 || !strings.HasPrefix(str0(out[0].(map[string]any), "instanceId"), "i-") {
			t.Fatalf("request %v response %v", items, out)
		}
		l := e.Label
		if l.Attribution.Kind != "aws_service" || l.Attribution.Value != "autoscaling.amazonaws.com" || l.Attribution.Confidence != "high" ||
			l.Write == nil || !*l.Write || l.PlannedInCode == nil || *l.PlannedInCode || l.Clickops || l.ActorIsPlatform || l.Scenario != "baseline" {
			t.Fatalf("label %+v", l)
		}
	}
	if n == 0 {
		t.Fatal("no scale-out in 20000 baseline events")
	}
}

// Every baseline record attributed to autoscaling.amazonaws.com, reads included, uses the one evidence-backed
// identity (AssumedRole through the service-linked role, see AutoScaling). The other service principals keep the
// AWSService type, which carries no role.
func TestServiceActorIdentityPerService(t *testing.T) {
	reads, others := 0, 0
	for _, e := range run(t, 20000, 5, 1) {
		id := ident(e)
		svc, _ := id["invokedBy"].(string)
		switch {
		case svc == "autoscaling.amazonaws.com":
			if id["type"] != "AssumedRole" || !strings.HasSuffix(str0(id, "arn"), ":assumed-role/AWSServiceRoleForAutoScaling/AutoScaling") {
				t.Fatalf("Auto Scaling identity %v", id)
			}
			if rec(e)["readOnly"] == true {
				reads++
			}
		case svc != "" && id["type"] == "AWSService":
			others++
			if _, ok := id["sessionContext"]; ok {
				t.Fatalf("AWSService identity with a session: %v", id)
			}
		}
	}
	if reads == 0 || others == 0 {
		t.Fatalf("no coverage: %d Auto Scaling reads, %d other service records", reads, others)
	}
}
