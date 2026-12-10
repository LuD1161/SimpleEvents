package timeline

import (
	"bytes"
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
	if k, f := before(4); !k || f != "e4" {
		t.Fatalf("e5: before %v from %s, want the second create", k, f)
	}
	if k, f := before(5); !k || f != "e5" {
		t.Fatalf("e6: before %v from %s, want e5 (the tie goes by source_event_id)", k, f)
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
		ev("okta.system_log", "o1", "i-3", t0+301, person("00u1", "disable", true)),
	})
	by := map[string]core.TimelineRow{}
	for _, r := range rows {
		by[r.SourceEventID] = r
	}
	if by["a1"].Incarnation != core.LifetimePreWindow || *by["a1"].Changed[0].BeforeKnown {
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
	// The truth, by id order, has p1 first (before from c1), then p2 (from p1), then p3 (from p2). The other order
	// (p2 from c1, p1 from p2, p3 from p1) is just as right.
	pr := asPredictions(rows)
	for i := range pr {
		pr[i].Changed = slices.Clone(pr[i].Changed)
	}
	set := func(id, from string) { pr[find(pr, id, "arn:aws:s3:::b")].Changed[0].BeforeFrom = from }
	set("p2", "c1")
	set("p1", "p2")
	set("p3", "p1")
	if r := Score(rows, pr); r.BeforeFromErrs != 0 || r.FlagErrors != 0 || r.OpErrors != 0 {
		t.Fatalf("the other order: %+v", r)
	}
	set("p3", "c1")
	pr[find(pr, "p1", "arn:aws:s3:::b")].Flags = nil
	pr[find(pr, "p3", "arn:aws:s3:::b")].Changed[1].Op = ""
	pr[find(pr, "c1", "arn:aws:s3:::b")].Flags = []string{core.FlagRecycledIdentity}
	if r := Score(rows, pr); r.BeforeFromErrs != 1 || r.FlagErrors != 2 || r.OpErrors != 1 {
		t.Fatalf("errors: from %d, flags %d, ops %d", r.BeforeFromErrs, r.FlagErrors, r.OpErrors)
	}
}
