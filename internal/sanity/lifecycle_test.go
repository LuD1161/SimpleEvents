package sanity_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/sanity"
)

// The fixtures are hand-built CloudTrail-shaped records with placeholder ids only.

const (
	acct   = "111111111111"
	oldKey = "AKIAEXAMPLEOLD000001"
	newKey = "AKIAEXAMPLENEW000001"
	bobKey = "AKIAEXAMPLEBOB000001"
	t0     = int64(1793404800) // 2026-10-31T00:00:00Z
)

func ts(t int64) string { return time.Unix(t, 0).UTC().Format(time.RFC3339) }

func userARN(name string) string { return "arn:aws:iam::" + acct + ":user/" + name }

// ctEvent builds one CloudTrail record. signer is the AKIA key that signed it; params are requestParameters.
func ctEvent(id, name string, at int64, user, signer string, params, resp map[string]any, errorCode string) core.Ev {
	rec := map[string]any{
		"eventVersion": "1.11", "eventID": id, "eventName": name, "eventTime": ts(at),
		"eventSource": "iam.amazonaws.com", "recipientAccountId": acct,
		"userIdentity": map[string]any{"type": "IAMUser", "accountId": acct, "userName": user,
			"arn": userARN(user), "accessKeyId": signer},
		"requestParameters": params, "responseElements": resp,
	}
	if errorCode != "" {
		rec["errorCode"] = errorCode
	}
	b, _ := json.Marshal(rec)
	eid := id
	return core.Ev{TS: float64(at), Source: "aws.cloudtrail", Record: json.RawMessage(b),
		Label: core.Label{EventID: &eid, Source: "aws.cloudtrail", Scenario: "baseline"}}
}

func createKey(id string, at int64, user, key string) core.Ev {
	return ctEvent(id, "CreateAccessKey", at, "admin", "AKIAEXAMPLEADMIN0001", map[string]any{"userName": user},
		map[string]any{"accessKey": map[string]any{"accessKeyId": key, "status": "Active", "userName": user}}, "")
}

func updateKey(id string, at int64, user, key, status string) core.Ev {
	return ctEvent(id, "UpdateAccessKey", at, "admin", "AKIAEXAMPLEADMIN0001",
		map[string]any{"userName": user, "accessKeyId": key, "status": status}, nil, "")
}

func deleteKey(id string, at int64, user, key string) core.Ev {
	return ctEvent(id, "DeleteAccessKey", at, "admin", "AKIAEXAMPLEADMIN0001",
		map[string]any{"userName": user, "accessKeyId": key}, nil, "")
}

func use(id string, at int64, user, key string) core.Ev {
	return ctEvent(id, "ListBuckets", at, user, key, nil, nil, "")
}

// truthJSONL is the truth file of the fixture, as generate --timeline-truth would write it with the lifecycle
// fields: each access key row is on the key, with its user in related (hub ADR-0002). The pre-window row keeps
// the older shape (a row on the user, path accessKeys/<id>) that files written before that change carry.
func truthJSONL() string {
	row := func(id, action, srcAction string, at int64, key, changed, extra string) string {
		return fmt.Sprintf(`{"source":"aws.cloudtrail","source_event_id":%q,"subject":%q,"entity_key":"aws:%s","occurred_at":%q,"action":%q,"source_action":%q%s,"actor":{"raw_identity":"%s"},"related":[%q],"truth_format":"timeline-truth/2"%s}`,
			id, key, key, ts(at), action, srcAction, changed, userARN("admin"), userARN("alice"), extra)
	}
	legacy := fmt.Sprintf(`{"source":"aws.cloudtrail","source_event_id":"pre-window-old","subject":%q,"entity_key":"aws:%s","occurred_at":%q,"action":"create","source_action":"CreateAccessKey","changed":[{"path":"accessKeys/%s","known":true}],"actor":{"raw_identity":"%s"},"truth_format":"timeline-truth/2","pre_window":true}`,
		userARN("alice"), userARN("alice"), ts(t0-200*86400), oldKey, userARN("admin"))
	return strings.Join([]string{
		legacy,
		row("ev-c1", "create", "CreateAccessKey", t0, newKey, "", `,"cause":"rotation"`),
		row("ev-u1", "update", "UpdateAccessKey", t0+3600, oldKey, `,"changed":[{"path":"status","known":true,"after":"Inactive"}]`, `,"cause":"rotation"`),
		row("ev-d1", "delete", "DeleteAccessKey", t0+86400, oldKey, "", `,"cause":"rotation"`),
		fmt.Sprintf(`{"source":"aws.cloudtrail","source_event_id":"noevent-1","subject":%q,"entity_key":"aws:%s","occurred_at":%q,"action":"delete","source_action":"DeleteUser","actor":{"raw_identity":"%s"},"no_event":"not_logged_by_default","cause":"cleanup"}`,
			userARN("carol"), userARN("carol"), ts(t0+7200), userARN("admin")),
		`{"source":"okta","source_event_id":"x","subject":"00u1","entity_key":"person:x","action":"update","actor":{"raw_identity":"00u2"}}`,
	}, "\n")
}

func parseTruth(t *testing.T, s string) []sanity.LifecycleTruthRow {
	t.Helper()
	var out []sanity.LifecycleTruthRow
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		var r sanity.LifecycleTruthRow
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func noEventLabel(at int64, resource string) core.Label {
	return core.NewNoEventLabel("aws.cloudtrail", float64(at), core.NoEvent{Reason: core.ReasonNotLoggedByDefault,
		Change: "IAM DeleteUser", Resource: resource, Actor: userARN("admin"), WouldBeVisibleVia: "CloudTrail"}, core.LabelOpts{})
}

// fixture is a valid run: alice rotates oldKey (pre-window) to newKey, bob signs with a baseline key the output
// never created, carol's deletion is unlogged.
func fixture() ([]core.Ev, []core.Label) {
	dup := deleteKey("ev-d1", t0+86400, "alice", oldKey)
	dup.Label.Duplicate = true
	poison := use("ev-poison", t0+90000, "alice", oldKey)
	poison.Label.Poison = "bad_json"
	evs := []core.Ev{
		use("ev-late", t0+90000, "alice", newKey), // out of order on purpose
		createKey("ev-c1", t0, "alice", newKey),
		use("ev-s1", t0+60, "alice", oldKey),
		use("ev-s2", t0+3600, "alice", oldKey), // same second as the disable: order unknown, allowed
		updateKey("ev-u1", t0+3600, "alice", oldKey, "Inactive"),
		use("ev-s3", t0+3700, "alice", newKey),
		ctEvent("ev-f1", "ListBuckets", t0+3800, "alice", oldKey, nil, nil, "InvalidClientTokenId"),
		deleteKey("ev-d1", t0+86400, "alice", oldKey),
		dup,
		poison,
		use("ev-b1", t0+100, "bob", bobKey),
	}
	labels := []core.Label{noEventLabel(t0+7200, userARN("carol"))}
	for _, e := range evs {
		labels = append(labels, e.Label)
	}
	return evs, labels
}

func rules(r sanity.LifecycleReport) map[string]int {
	out := map[string]int{}
	for _, v := range r.Violations {
		out[v.Rule]++
	}
	return out
}

func TestLifecycleValidRunPasses(t *testing.T) {
	evs, labels := fixture()
	rep := sanity.CheckLifecycle(evs, labels, parseTruth(t, truthJSONL()))
	if len(rep.Violations) != 0 {
		t.Fatalf("violations on a valid run: %v", rep.Violations)
	}
	// Keys: old, new, bob's and the admin key that signs the lifecycle calls; the last two are pre-existing unknown.
	// Signed successes: five uses and four lifecycle deliveries (the duplicate counts once per delivery).
	if rep.Keys != 4 || rep.PreExistingUnknown != 2 || rep.LifecycleRecords != 3 || rep.TruthRows != 4 || rep.SignedSuccesses != 9 {
		t.Fatalf("counters %+v", rep)
	}
}

func TestL1DeadSuccess(t *testing.T) {
	cases := map[string]core.Ev{
		"after disable":  use("ev-x", t0+3601, "alice", oldKey),
		"after delete":   use("ev-x", t0+86500, "alice", oldKey),
		"before create":  use("ev-x", t0-10, "alice", newKey),
		"unknown key ok": use("ev-x", t0+86500, "bob", bobKey),
	}
	for name, e := range cases {
		evs, labels := fixture()
		rep := sanity.CheckLifecycle(append(evs, e), labels, parseTruth(t, truthJSONL()))
		got := rules(rep)[sanity.RuleL1NoDeadSuccess]
		want := 1
		if name == "unknown key ok" {
			want = 0
		}
		if got != want || len(rep.Violations) != want {
			t.Errorf("%s: %d L1, want %d: %v", name, got, want, rep.Violations)
		}
	}
	// A failed call by a dead key is not a dead success.
	evs, labels := fixture()
	evs = append(evs, ctEvent("ev-x", "ListBuckets", t0+86500, "alice", oldKey, nil, nil, "InvalidClientTokenId"))
	if rep := sanity.CheckLifecycle(evs, labels, parseTruth(t, truthJSONL())); len(rep.Violations) != 0 {
		t.Fatalf("failed call reported: %v", rep.Violations)
	}
}

func TestL2LogReplay(t *testing.T) {
	evs, labels := fixture()
	// The truth says the disable happened two hours before the log shows it.
	truth := strings.Replace(truthJSONL(), ts(t0+3600), ts(t0-3600), 1)
	rep := sanity.CheckLifecycle(evs, labels, parseTruth(t, truth))
	if rules(rep)[sanity.RuleL2LogReplay] != 1 {
		t.Fatalf("want one L2, got %v", rep.Violations)
	}
	// An explicit state field wins over the action.
	truth = strings.Replace(truthJSONL(), `"cause":"rotation"}`, `"cause":"rotation","state":"deleted"}`, 1)
	rep = sanity.CheckLifecycle(evs, labels, parseTruth(t, truth))
	if rules(rep)[sanity.RuleL2LogReplay] != 1 {
		t.Fatalf("want one L2 for the create row stated deleted, got %v", rep.Violations)
	}
}

func TestL3OneRecordPerTransition(t *testing.T) {
	// A logged row whose record is missing.
	evs, labels := fixture()
	truth := truthJSONL() + "\n" + fmt.Sprintf(`{"source":"aws.cloudtrail","source_event_id":"ev-missing","subject":%q,"entity_key":"aws:%s","occurred_at":%q,"action":"create","source_action":"CreateUser","actor":{"raw_identity":"x"}}`,
		userARN("dave"), userARN("dave"), ts(t0+500))
	if got := rules(sanity.CheckLifecycle(evs, labels, parseTruth(t, truth)))[sanity.RuleL3OneRecord]; got != 1 {
		t.Fatalf("missing record: %d L3", got)
	}
	// A row naming a record of another event.
	truth = strings.Replace(truthJSONL(), `"source_event_id":"ev-u1"`, `"source_event_id":"ev-s3"`, 1)
	if got := rules(sanity.CheckLifecycle(evs, labels, parseTruth(t, truth)))[sanity.RuleL3OneRecord]; got != 1 {
		t.Fatalf("wrong record: %d L3", got)
	}
	// An unlogged row with no NoEvent label, then with two.
	if got := rules(sanity.CheckLifecycle(evs, labels[1:], parseTruth(t, truthJSONL())))[sanity.RuleL3OneRecord]; got != 1 {
		t.Fatalf("no label: %d L3", got)
	}
	two := append([]core.Label{noEventLabel(t0+7200, userARN("carol"))}, labels...)
	if got := rules(sanity.CheckLifecycle(evs, two, parseTruth(t, truthJSONL())))[sanity.RuleL3OneRecord]; got != 1 {
		t.Fatalf("two labels: %d L3", got)
	}
	// Two truth rows for one key naming one record.
	truth = truthJSONL() + "\n" + strings.Split(truthJSONL(), "\n")[2]
	if got := rules(sanity.CheckLifecycle(evs, labels, parseTruth(t, truth)))[sanity.RuleL3OneRecord]; got != 1 {
		t.Fatalf("duplicate rows: %d L3", got)
	}
}

func TestL5TwoKeysPerUser(t *testing.T) {
	third := "AKIAEXAMPLETHIRD0001"
	// Created while oldKey is disabled and newKey active: three live keys.
	evs, labels := fixture()
	evs = append(evs, createKey("ev-c2", t0+7200, "alice", third))
	if got := rules(sanity.CheckLifecycle(evs, labels, parseTruth(t, truthJSONL())))[sanity.RuleL5TwoKeys]; got != 1 {
		t.Fatalf("third key: %d L5", got)
	}
	// Created in the same second oldKey is deleted: the delete counts first, so two keys.
	evs, labels = fixture()
	evs = append(evs, createKey("ev-c2", t0+86400, "alice", third))
	if rep := sanity.CheckLifecycle(evs, labels, parseTruth(t, truthJSONL())); rules(rep)[sanity.RuleL5TwoKeys] != 0 {
		t.Fatalf("same-second swap reported: %v", rep.Violations)
	}
}

// L7: the rules can fail. Every single-record corruption of the valid run's lifecycle records (dropped, or moved
// two hours later) must be reported by L1 or L2.
func TestL7MutationsAreCaught(t *testing.T) {
	base, labels := fixture()
	truth := parseTruth(t, truthJSONL())
	tried := 0
	for i, e := range base {
		if !strings.Contains(string(e.Record.(json.RawMessage)), "AccessKey\"") || e.Label.Duplicate {
			continue
		}
		var rec map[string]any
		_ = json.Unmarshal(e.Record.(json.RawMessage), &rec)
		for _, mut := range []string{"drop", "later"} {
			evs := []core.Ev{}
			for j, x := range base {
				if j == i || (x.Label.Duplicate && x.Label.EventID != nil && *x.Label.EventID == *e.Label.EventID) {
					if mut == "later" && j == i {
						m := map[string]any{}
						for k, v := range rec {
							m[k] = v
						}
						m["eventTime"] = ts(int64(x.TS) + 7200)
						b, _ := json.Marshal(m)
						x.Record = json.RawMessage(b)
						evs = append(evs, x)
					}
					continue
				}
				evs = append(evs, x)
			}
			tried++
			rep := sanity.CheckLifecycle(evs, labels, truth)
			by := rules(rep)
			if by[sanity.RuleL1NoDeadSuccess]+by[sanity.RuleL2LogReplay] == 0 {
				t.Errorf("%s %s %s: not caught by L1 or L2: %v", mut, rec["eventName"], rec["eventID"], rep.Violations)
			}
		}
	}
	if tried != 6 {
		t.Fatalf("tried %d mutations, want 6 (three lifecycle records, two corruptions each)", tried)
	}
}

// The streaming API gives the same answer as CheckLifecycle when fed events in any order.
func TestLifecycleCheckerStreaming(t *testing.T) {
	evs, labels := fixture()
	evs = append(evs, use("ev-x", t0+86500, "alice", oldKey))
	c := sanity.NewLifecycleChecker()
	for _, r := range parseTruth(t, truthJSONL()) {
		c.AddTruth(r)
	}
	for _, l := range labels {
		c.AddLabel(l)
	}
	var recs []*sanity.Rec
	for i := len(evs) - 1; i >= 0; i-- {
		r, err := sanity.Decode(&evs[i])
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
		c.Index(r)
	}
	for _, r := range recs {
		c.Use(r)
	}
	rep := c.Finish()
	if len(rep.Violations) != 1 || rep.Violations[0].Rule != sanity.RuleL1NoDeadSuccess || rep.Violations[0].EventID != "ev-x" {
		t.Fatalf("got %v", rep.Violations)
	}
}

// lifecycle.leaver_acts: an event acting as a person after the truth's left_at is reported, in any source; a
// call signed with the person's IAM user key, and an incident planting an offboarded account still in use, are not.
func TestLeaverActs(t *testing.T) {
	const who = "leaver@example.com"
	left := t0 + 3600
	truth := []sanity.LifecycleTruthRow{{TimelineRow: core.TimelineRow{Source: "lifecycle.plan", SourceEventID: "fact:left:" + who,
		Subject: who, OccurredAt: ts(left), Fact: core.FactLeft}}}
	person := core.Attribution{Kind: "person", Value: who, Confidence: "high"}
	okta := func(id string, at int64, inc string, dets ...string) core.Ev {
		l := core.NewLabel(id, "okta.system_log", core.LabelOpts{Attribution: person, Incident: inc, Detections: dets})
		return core.Ev{Source: "okta.system_log", Record: map[string]any{"uuid": id, "published": ts(at)}, Label: l}
	}
	script := ctEvent("ct-1", "ListRoles", left+60, "leaver-ci", oldKey, nil, nil, "")
	script.Label.Attribution = &core.Attribution{Kind: "person", Value: who, Confidence: "low"}
	evs := []core.Ev{okta("o-1", left-60, ""), okta("o-2", left+60, ""), script,
		okta("o-3", left+120, "offboarded-1", "offboarded_still_active"), okta("o-4", left+180, "offboarded-1")}
	var got []string
	for _, v := range sanity.CheckLifecycle(evs, nil, truth).Violations {
		if v.Rule == sanity.RuleLeaverActs {
			got = append(got, v.EventID)
		}
	}
	if strings.Join(got, ",") != "o-2" {
		t.Fatalf("leaver violations %v, want o-2 only", got)
	}
}

// L4: an auth_rejected label follows the Outcome table: a probed family with its observed error, or, only when
// unverified outcomes are allowed, an unprobed family marked as assumed.
func TestL4OutcomeTable(t *testing.T) {
	label := func(change string) core.Label {
		return core.NewNoEventLabel("aws.cloudtrail", float64(t0), core.NoEvent{Reason: core.ReasonAuthRejected, Change: change}, core.LabelOpts{})
	}
	good := label("sts:GetCallerIdentity signed with access key " + oldKey + ", which is disabled: rejected at authentication with InvalidClientTokenId (HTTP 403)")
	wrong := label("s3:ListBuckets signed with access key " + oldKey + ", which is disabled: rejected at authentication with InvalidClientTokenId (HTTP 403)")
	assumed := label("kms:Decrypt signed with access key " + oldKey + ", which is disabled: rejected at authentication (outcome assumed: this service was not probed, so the error code is unknown)")
	count := func(allow bool, ls ...core.Label) int {
		c := sanity.NewLifecycleChecker()
		c.AllowUnverifiedOutcomes = allow
		for _, l := range ls {
			c.AddLabel(l)
		}
		n := 0
		for _, v := range c.Finish().Violations {
			if v.Rule == sanity.RuleL4Outcome {
				n++
			}
		}
		return n
	}
	if count(false, good) != 0 || count(false, wrong) != 1 || count(false, assumed) != 1 || count(true, assumed) != 0 || count(true, wrong) != 1 {
		t.Fatal("L4 verdicts")
	}
}
