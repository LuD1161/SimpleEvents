package timeline

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

const t0 = 1793491200.0 // 2026-11-01T00:00:00Z

// ev is one event of an incident carrying the given changes.
func ev(source, id, incident string, ts float64, ch ...core.Change) *core.Ev {
	e := &core.Ev{TS: ts, Source: source, Changes: ch}
	e.Label.EventID, e.Label.Scenario = &id, "change.test"
	e.Label.Incident = &incident
	return e
}

var policy = []core.ChangePath{{Path: "bucketPolicy", Known: true}}

func bucket(action, life string, paths ...core.ChangePath) core.Change {
	return core.Change{Subject: "arn:aws:s3:::b", Entity: "aws:arn:aws:s3:::b", Action: action, Lifetime: life, Paths: paths, ActorRaw: "arn:x"}
}

func TestRowsIncarnationsAndBefore(t *testing.T) {
	dup := ev("aws.cloudtrail", "e2", "i-1", t0+10.4, bucket("update", "L1", policy...))
	dup.Label.Duplicate = true
	rows := Rows([]*core.Ev{
		ev("aws.cloudtrail", "e1", "i-1", t0+0.7, bucket("create", "L1")),
		ev("aws.cloudtrail", "e2", "i-1", t0+10.4, bucket("update", "L1", policy...)),
		dup,
		ev("aws.cloudtrail", "e3", "i-1", t0+20, bucket("delete", "L1")),
		ev("aws.cloudtrail", "e4", "i-1", t0+30, bucket("create", "L2")),
		ev("aws.cloudtrail", "e6", "i-1", t0+40.9, bucket("update", "L2", policy...)),
		ev("aws.cloudtrail", "e5", "i-1", t0+40.1, bucket("update", "L2", policy...)), // same second, smaller id: first
	})
	if len(rows) != 6 {
		t.Fatalf("%d rows, want 6 (the re-delivery is not a row)", len(rows))
	}
	var ids, incs []string
	for _, r := range rows {
		ids, incs = append(ids, r.SourceEventID), append(incs, r.Incarnation)
	}
	if strings.Join(ids, ",") != "e1,e2,e3,e4,e5,e6" {
		t.Fatalf("order %v", ids)
	}
	l1, l2 := "2026-11-01T00:00:00Z", "2026-11-01T00:00:30Z"
	if !slices.Equal(incs, []string{l1, l1, l1, l2, l2, l2}) {
		t.Fatalf("incarnations %v", incs)
	}
	before := func(i int) (bool, string) { c := rows[i].Changed[0]; return *c.BeforeKnown, c.BeforeFrom }
	if k, f := before(1); !k || f != "e1" {
		t.Fatalf("first policy: before %v from %s, want the create", k, f)
	}
	// e5 and e6 write the policy in one second: neither before names one row (ADR-0002).
	for i, want := range map[int][]string{4: {"e4", "e6"}, 5: {"e4", "e5"}} {
		c := rows[i].Changed[0]
		if *c.BeforeKnown || c.BeforeFrom != "" || !slices.Equal(c.BeforeCandidates, want) {
			t.Fatalf("%s: before %+v, want unknown with candidates %v", rows[i].SourceEventID, c, want)
		}
		if !slices.Contains(rows[i].Flags, core.FlagOrderAmbiguous) {
			t.Fatalf("%s: a same-second row by one actor is flagged too: %v", rows[i].SourceEventID, rows[i].Flags)
		}
	}
	for _, r := range rows {
		if r.TruthFormat != core.TruthFormat {
			t.Fatalf("row %s truth_format %q", r.SourceEventID, r.TruthFormat)
		}
	}
	if rows[0].OccurredAt != "2026-11-01T00:00:00Z" {
		t.Fatalf("CloudTrail occurred_at %s, want seconds", rows[0].OccurredAt)
	}
}

func TestRowsPreWindowUnknownStartAndSources(t *testing.T) {
	person := func(subject, action string, known bool) core.Change {
		return core.Change{Subject: subject, Entity: "person:p", Action: action, Paths: []core.ChangePath{{Path: "status", Known: known}}}
	}
	rows := Rows([]*core.Ev{
		ev("aws.cloudtrail", "a1", "i-1", t0, bucket("update", core.LifetimePreWindow, policy...)),
		ev("aws.cloudtrail", "a2", "i-1", t0+5, bucket("update", core.LifetimePreWindow, core.ChangePath{Path: "bucketPolicy"})),
		ev("aws.cloudtrail", "a3", "i-1", t0+9, bucket("update", core.LifetimePreWindow, policy...)),
		ev("aws.cloudtrail", "g1", "i-2", t0+100, bucket("update", "L9", policy...)),
		ev("aws.cloudtrail", "g2", "i-2", t0+200, bucket("update", "L9", policy...)),
		ev("google.workspace", "w1", "i-3", t0+300.123, person("p@example.com", "create", true)),
		ev("okta.system_log", "o1", "i-3", t0+301, person("00u1", "update", true)),
	})
	by := map[string]core.TimelineRow{}
	for _, r := range rows {
		by[r.SourceEventID] = r
	}
	// A lifetime that began before the log is named by its first row, like one whose create fell in a gap.
	if by["a1"].Incarnation != UnknownStartPrefix+"2026-11-01T00:00:00Z" || by["a3"].Incarnation != by["a1"].Incarnation ||
		*by["a1"].Changed[0].BeforeKnown {
		t.Fatalf("pre-window first row: %+v", by["a1"])
	}
	if k := *by["a3"].Changed[0].BeforeKnown; k {
		t.Fatal("before is unknown after a row whose value the log did not carry")
	}
	if by["g1"].Incarnation != UnknownStartPrefix+"2026-11-01T00:01:40Z" || by["g2"].Incarnation != by["g1"].Incarnation {
		t.Fatalf("unknown start: %q %q", by["g1"].Incarnation, by["g2"].Incarnation)
	}
	if !*by["g2"].Changed[0].BeforeKnown || by["g2"].Changed[0].BeforeFrom != "g1" {
		t.Fatal("rows of one unknown-start lifetime share it")
	}
	if by["w1"].OccurredAt != "2026-11-01T00:05:00.123Z" || by["w1"].Incarnation != "" || by["w1"].Changed[0].BeforeKnown != nil {
		t.Fatalf("workspace row %+v", by["w1"])
	}
	if *by["o1"].Changed[0].BeforeKnown {
		t.Fatal("a Workspace create does not tell the Okta status before")
	}
}

func TestRowsKeepsActorLinkProvedBySessionEvent(t *testing.T) {
	e := ev("aws.cloudtrail", "write-2", "i-1", t0, core.Change{
		Subject: "arn:aws:ssm:us-east-1:111111111111:parameter/reused-key-case", Entity: "aws:parameter/reused-key-case",
		Action: "update", ActorRaw: "arn:aws:sts::111111111111:assumed-role/example/person-b@example.com",
		ActorEntity: "person:B", ActorSession: "assume-role-2", ActorNot: "person:A",
	})
	rows := Rows([]*core.Ev{e})
	if len(rows) != 1 || rows[0].Actor.EntityKey != "person:B" || rows[0].Actor.MustNotLink != "person:A" {
		t.Fatalf("session evidence did not preserve expected and forbidden actors: %+v", rows)
	}
}

func TestRowsPreWindowSharedAcrossIncidents(t *testing.T) {
	baseline := func(id string, ts float64, ch core.Change) *core.Ev {
		e := ev("aws.cloudtrail", id, "", ts, ch)
		e.Label.Incident, e.Label.Scenario = nil, "baseline"
		return e
	}
	rows := Rows([]*core.Ev{
		baseline("b1", t0, bucket("update", core.LifetimePreWindow, policy...)),
		ev("aws.cloudtrail", "x1", "i-1", t0+60, bucket("update", core.LifetimePreWindow, policy...)),
		baseline("b2", t0+120, bucket("update", core.LifetimePreWindow, policy...)),
		ev("aws.cloudtrail", "y1", "i-2", t0+180, bucket("update", core.LifetimePreWindow, policy...)),
	})
	want := UnknownStartPrefix + "2026-11-01T00:00:00Z"
	for i, r := range rows {
		if r.Incarnation != want {
			t.Fatalf("%s: incarnation %q, want %q: an entity has one lifetime that began before the log", r.SourceEventID, r.Incarnation, want)
		}
		if i > 0 {
			// One lifetime and one source: each write's before is the previous write, whoever made it.
			if c := r.Changed[0]; !*c.BeforeKnown || c.BeforeFrom != rows[i-1].SourceEventID {
				t.Fatalf("%s: before %v from %q, want %s", r.SourceEventID, *c.BeforeKnown, c.BeforeFrom, rows[i-1].SourceEventID)
			}
		}
	}
}

func TestRowsGapLifetimeKeyedByIncident(t *testing.T) {
	// Two incidents each write a lifetime whose create is missing but did not begin before the log: nothing ties
	// them to one lifetime, so each is named by its own first row.
	rows := Rows([]*core.Ev{
		ev("aws.cloudtrail", "g1", "i-1", t0, bucket("update", "L1", policy...)),
		ev("aws.cloudtrail", "g2", "i-2", t0+60, bucket("update", "L1", policy...)),
		ev("aws.cloudtrail", "g3", "i-1", t0+120, bucket("update", "L1", policy...)),
	})
	by := map[string]core.TimelineRow{}
	for _, r := range rows {
		by[r.SourceEventID] = r
	}
	if by["g1"].Incarnation != UnknownStartPrefix+"2026-11-01T00:00:00Z" || by["g3"].Incarnation != by["g1"].Incarnation {
		t.Fatalf("incident i-1: %q %q", by["g1"].Incarnation, by["g3"].Incarnation)
	}
	if by["g2"].Incarnation != UnknownStartPrefix+"2026-11-01T00:01:00Z" {
		t.Fatalf("incident i-2: %q, want its own unknown start", by["g2"].Incarnation)
	}
	if c := by["g3"].Changed[0]; !*c.BeforeKnown || c.BeforeFrom != "g1" {
		t.Fatalf("g3: before from %q, want g1 of the same lifetime", c.BeforeFrom)
	}
}

func TestWriteRead(t *testing.T) {
	rows := Rows([]*core.Ev{ev("aws.cloudtrail", "e1", "i-1", t0, bucket("create", "L1")), ev("aws.cloudtrail", "e2", "i-1", t0+1, bucket("update", "L1", policy...))})
	var b bytes.Buffer
	if err := Write(&b, rows); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFrom(strings.NewReader(b.String()+"\n\n"), "x")
	if err != nil || len(got) != 2 || got[1].Changed[0].BeforeFrom != "e1" {
		t.Fatalf("%v %+v", err, got)
	}
	path := t.TempDir() + "/t.jsonl"
	if err := WriteFile(path, rows); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(path); err != nil || len(got) != 2 {
		t.Fatalf("%v %d", err, len(got))
	}
	for _, bad := range []string{"not json", `{"source":"a"}`} {
		if _, err := ReadFrom(strings.NewReader(bad), "bad"); err == nil || !strings.Contains(err.Error(), "bad:1") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := Read(t.TempDir() + "/missing"); err == nil {
		t.Error("a missing file must fail")
	}
	if err := WriteFile(t.TempDir()+"/no/such/dir/f", rows); err == nil {
		t.Error("an unwritable path must fail")
	}
}

// Two actors in one second: both rows are flagged, either order is accepted, and the flag itself is graded.
func TestAmbiguousTieOpsAndFlags(t *testing.T) {
	by := func(actor string, action string, life string, paths ...core.ChangePath) core.Change {
		c := bucket(action, life, paths...)
		c.ActorRaw = actor
		return c
	}
	add := core.ChangePath{Path: "members", Known: true, Op: "add"}
	rows := Rows([]*core.Ev{
		ev("aws.cloudtrail", "c1", "i-1", t0, by("x", "create", "L1")),
		ev("aws.cloudtrail", "p2", "i-1", t0+10.2, by("x", "update", "L1", policy...)),
		ev("aws.cloudtrail", "p1", "i-1", t0+10.8, by("y", "update", "L1", policy...)),
		ev("aws.cloudtrail", "p3", "i-1", t0+20, by("x", "update", "L1", policy[0], add)),
	})
	for _, r := range rows[1:3] {
		if !slices.Equal(r.Flags, []string{core.FlagOrderAmbiguous}) {
			t.Fatalf("tie row %s flags %v", r.SourceEventID, r.Flags)
		}
	}
	if rows[0].Flags != nil || rows[3].Flags != nil || rows[3].Changed[1].Op != "add" || rows[3].Changed[0].Op != "set" {
		t.Fatalf("%+v %+v", rows[0], rows[3])
	}
	if c := rows[3].Changed[0]; *c.BeforeKnown || !slices.Equal(c.BeforeCandidates, []string{"p1", "p2"}) {
		t.Fatalf("p3 after the tie: %+v", c)
	}
	for i, want := range map[int][]string{1: {"c1", "p2"}, 2: {"c1", "p1"}} {
		if c := rows[i].Changed[0]; *c.BeforeKnown || !slices.Equal(c.BeforeCandidates, want) {
			t.Fatalf("%s: %+v, want candidates %v", rows[i].SourceEventID, c, want)
		}
	}
	pr := asPredictions(rows)
	for i := range pr {
		pr[i].Changed = slices.Clone(pr[i].Changed)
	}
	if r := Score(rows, pr); r.BeforeErrors != 0 || r.BeforeFromErrs != 0 || r.TruthFormat != core.TruthFormat {
		t.Fatalf("perfect: %+v", r)
	}
	// Candidates the tool names must be the truth's set; a known before on a tie is a before error.
	pr[find(pr, "p1", "arn:aws:s3:::b")].Changed[0].BeforeCandidates = []string{"c1"}
	known := true
	pr[find(pr, "p2", "arn:aws:s3:::b")].Changed[0].BeforeKnown = &known
	pr[find(pr, "p1", "arn:aws:s3:::b")].Flags = nil
	pr[find(pr, "p3", "arn:aws:s3:::b")].Changed[1].Op = ""
	pr[find(pr, "c1", "arn:aws:s3:::b")].Flags = []string{core.FlagRecycledIdentity}
	if r := Score(rows, pr); r.BeforeErrors != 1 || r.BeforeFromErrs != 1 || r.FlagErrors != 2 || r.OpErrors != 1 {
		t.Fatalf("errors: before %d, from %d, flags %d, ops %d", r.BeforeErrors, r.BeforeFromErrs, r.FlagErrors, r.OpErrors)
	}
}

// Adds in one second commute: each keeps the before of the row order. An add with a remove ties.
func TestCommutingAddsAndAddRemoveTie(t *testing.T) {
	add := core.ChangePath{Path: "members", Known: true, Op: "add"}
	rm := core.ChangePath{Path: "members", Known: true, Op: "remove"}
	rows := Rows([]*core.Ev{
		ev("aws.cloudtrail", "c1", "i-1", t0, bucket("create", "L1", core.ChangePath{Path: "members", Known: true})),
		ev("aws.cloudtrail", "a1", "i-1", t0+10.1, bucket("update", "L1", add)),
		ev("aws.cloudtrail", "a2", "i-1", t0+10.6, bucket("update", "L1", add)),
		ev("aws.cloudtrail", "a3", "i-1", t0+20.1, bucket("update", "L1", add)),
		ev("aws.cloudtrail", "r1", "i-1", t0+20.6, bucket("update", "L1", rm)),
	})
	if c := rows[1].Changed[0]; !*c.BeforeKnown || c.BeforeFrom != "c1" || c.BeforeCandidates != nil {
		t.Fatalf("a1: %+v", c)
	}
	if c := rows[2].Changed[0]; !*c.BeforeKnown || c.BeforeFrom != "a1" {
		t.Fatalf("a2: %+v", c)
	}
	if c := rows[4].Changed[0]; *c.BeforeKnown || !slices.Equal(c.BeforeCandidates, []string{"a2", "a3"}) {
		t.Fatalf("r1: %+v", c)
	}
}

// A whole-entity change (*) ties with every path written in its second, and leaves the path unknown afterwards.
func TestWholeEntityTie(t *testing.T) {
	star := core.ChangePath{Path: "*"}
	rows := Rows([]*core.Ev{
		ev("aws.cloudtrail", "c1", "i-1", t0, bucket("create", "L1", policy...)),
		ev("aws.cloudtrail", "p1", "i-1", t0+10.2, bucket("update", "L1", policy...)),
		ev("aws.cloudtrail", "s1", "i-1", t0+10.7, bucket("update", "L1", star)),
		ev("aws.cloudtrail", "p2", "i-1", t0+20, bucket("update", "L1", policy...)),
	})
	by := map[string]core.TimelineChanged{}
	for _, r := range rows {
		if r.Action != "create" {
			by[r.SourceEventID] = r.Changed[0]
		}
	}
	if c := by["p1"]; *c.BeforeKnown || !slices.Equal(c.BeforeCandidates, []string{"c1", "s1"}) {
		t.Fatalf("p1: %+v", c)
	}
	if c := by["s1"]; *c.BeforeKnown || !slices.Equal(c.BeforeCandidates, []string{"c1", "p1"}) {
		t.Fatalf("s1: %+v", c)
	}
	if c := by["p2"]; *c.BeforeKnown || c.BeforeCandidates != nil {
		t.Fatalf("p2 after a whole-entity tie: %+v", c)
	}
}

// An AWS link stands only on Identity Center user context in the record.
func TestLinkEvidenced(t *testing.T) {
	withLink := func(id string, rec any) *core.Ev {
		c := bucket("update", "L1", policy...)
		c.ActorEntity = "person:p"
		e := ev("aws.cloudtrail", id, "i-1", t0, c)
		e.Record = rec
		return e
	}
	ui := func(obo map[string]any) map[string]any {
		u := map[string]any{"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_AdministratorAccess_0123456789abcdef/p@example.com"}
		if obo != nil {
			u["onBehalfOf"] = obo
		}
		return map[string]any{"userIdentity": u}
	}
	full := map[string]any{"userId": "11111111-2222-4333-8444-555555555555", "identityStoreArn": "arn:aws:identitystore::111111111111:identitystore/d-0123456789"}
	rows := Rows([]*core.Ev{
		withLink("ok", ui(full)),
		withLink("name-only", ui(nil)),
		withLink("no-store", ui(map[string]any{"userId": "u"})),
		withLink("no-record", nil),
	})
	for _, r := range rows {
		want := ""
		if r.SourceEventID == "ok" {
			want = "person:p"
		}
		if r.Actor.EntityKey != want {
			t.Errorf("%s: link %q, want %q", r.SourceEventID, r.Actor.EntityKey, want)
		}
	}
	okta := ev("okta.system_log", "o1", "i-1", t0, core.Change{Subject: "00u1", Entity: "person:q", Action: "update", ActorRaw: "00u2", ActorEntity: "person:p"})
	if r := Rows([]*core.Ev{okta}); r[0].Actor.EntityKey != "person:p" {
		t.Fatalf("an Okta actor names the person directly: %+v", r[0].Actor)
	}
}

// A pod's record names only its role, so its link stands on the AssumeRoleWithWebIdentity record that issued its
// key. score-timeline then tells a correct service account from a missing one, a wrong one and a guess where the
// opening record is not in the log.
func TestWorkloadLinks(t *testing.T) {
	const orders, billing = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE:system:serviceaccount:orders:api", "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE:system:serviceaccount:billing:api"
	pod := func(id, link, session string) *core.Ev {
		c := bucket("update", "L1", policy...)
		c.ActorEntity, c.ActorSession, c.Kind = link, session, core.KindWorkload
		e := ev("aws.cloudtrail", id, "i-1", t0, c)
		e.Record = map[string]any{"userIdentity": map[string]any{"type": "AssumedRole"}}
		return e
	}
	truth := Rows([]*core.Ev{pod("o1", orders, "s1"), pod("o2", orders, "s1"), pod("o3", orders, "s1"), pod("b1", billing, "s2"),
		pod("b2", billing, "s2"), pod("none", billing, ""), pod("early", "", "")})
	links := map[string]string{}
	for _, r := range truth {
		links[r.SourceEventID] = r.Actor.EntityKey
	}
	if links["o1"] != orders || links["b1"] != billing || links["none"] != "" || links["early"] != "" {
		t.Fatalf("links %v", links)
	}
	pred := slices.Clone(truth)
	for i := range pred {
		switch pred[i].SourceEventID {
		case "o2":
			pred[i].Actor.EntityKey = "" // missing
		case "b2", "early":
			pred[i].Actor.EntityKey = orders // wrong
		}
	}
	if a := Score(truth, pred); a.ActorCorrect != 3 || a.ActorMissing != 1 || a.ActorWrong != 2 {
		t.Fatalf("score %+v", a)
	}
}

// Format 1 truth (no truth_format) is still scored: pre-window accepts an unknown-start prediction.
func TestScoreFormat1(t *testing.T) {
	no := false
	truth := []core.TimelineRow{{Source: "aws.cloudtrail", SourceEventID: "a1", Subject: "s", EntityKey: "aws:s", Action: "update",
		Incarnation: core.LifetimePreWindow, Changed: []core.TimelineChanged{{Path: "p", BeforeKnown: &no}}}}
	pred := slices.Clone(truth)
	pred[0].Incarnation = UnknownStartPrefix + "2026-11-01T00:00:00Z"
	r := Score(truth, pred)
	if r.TruthFormat != "1" || r.IncarnationErr != 0 {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(Render(r), "truth format 1") {
		t.Fatalf("text: %s", Render(r))
	}
	pred[0].Incarnation = "2026-11-01T00:00:00Z"
	if r := Score(truth, pred); r.IncarnationErr != 1 {
		t.Fatalf("a create-time id is not pre-window: %+v", r)
	}
}

// The truth writer refuses a verb outside create, update and delete (hub ADR-0002, "Noun and verb": "every action
// is one of the three verbs"), so no producer can bring back disable, enable, add_member, grant, revoke or rename.
func TestWriteRefusesOtherVerbs(t *testing.T) {
	for _, action := range []string{"disable", "enable", "add_member", "remove_member", "grant", "revoke", "rename"} {
		row := core.TimelineRow{Source: "okta.system_log", SourceEventID: "o1", Subject: "00u1", EntityKey: "person:p", Action: action}
		var b strings.Builder
		if err := Write(&b, []core.TimelineRow{row}); err == nil || !strings.Contains(err.Error(), action) {
			t.Errorf("%s: err %v", action, err)
		}
	}
	for _, action := range core.ChangeActions {
		row := core.TimelineRow{Source: "okta.system_log", SourceEventID: "o1", Subject: "00u1", EntityKey: "person:p", Action: action}
		if err := Write(io.Discard, []core.TimelineRow{row}); err != nil {
			t.Errorf("%s: %v", action, err)
		}
	}
}
