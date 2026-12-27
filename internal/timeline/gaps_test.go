package timeline

import (
	"slices"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

const acct = "111111111111"

// trailEv is a CloudTrail control call (StopLogging, StartLogging, CreateTrail, DeleteTrail) on trail.
func trailEv(id string, ts float64, name, trail string) *core.Ev {
	e := ev("aws.cloudtrail", id, "i-1", ts)
	e.Account = acct
	e.Record = map[string]any{"eventName": name, "recipientAccountId": acct,
		"requestParameters": map[string]any{"name": "arn:aws:cloudtrail:us-east-1:" + acct + ":trail/" + trail}}
	return e
}

// other is a delivered event of the account that changes nothing.
func other(ts float64) *core.Ev {
	e := ev("aws.cloudtrail", "x", "", ts)
	e.Account = acct
	e.Record = map[string]any{"eventName": "ListBuckets", "recipientAccountId": acct}
	return e
}

func write(id string, ts float64, ch core.Change) *core.Ev {
	e := ev("aws.cloudtrail", id, "i-1", ts, ch)
	e.Account = acct
	return e
}

// before returns the before of the bucketPolicy path on the row with id.
func before(t *testing.T, rows []core.TimelineRow, id string) core.TimelineChanged {
	t.Helper()
	for _, r := range rows {
		if r.SourceEventID == id {
			return r.Changed[0]
		}
	}
	t.Fatalf("no row %s", id)
	return core.TimelineChanged{}
}

// The drift audit's D09 repro: a policy write, the trail stopped, restarted two minutes later, a second write.
// Nothing of the account is delivered inside the window, so it is a coverage gap and the second write's before is
// unknown (hub ADR-0002: "Across a gap, before is shown as unknown"). Each piece of evidence the ADR accepts
// clears the window, and an event in the stop's or the start's own second is no evidence.
func TestBeforeAcrossTrailGap(t *testing.T) {
	base := func() []*core.Ev {
		return []*core.Ev{
			write("c1", t0, bucket("create", "L1")),
			write("p1", t0+10, bucket("update", "L1", policy...)),
			trailEv("stop", t0+20, "StopLogging", "main"),
			trailEv("start", t0+140, "StartLogging", "main"),
			write("p2", t0+260, bucket("update", "L1", policy...)),
		}
	}
	known := func(evs []*core.Ev) bool {
		c := before(t, Rows(evs), "p2")
		return *c.BeforeKnown
	}
	gapRow := before(t, Rows(base()), "p2")
	if *gapRow.BeforeKnown || gapRow.BeforeFrom != "" || gapRow.BeforeCandidates != nil {
		t.Fatalf("across the gap: %+v", gapRow)
	}
	if c := before(t, Rows(base()), "p1"); !*c.BeforeKnown || c.BeforeFrom != "c1" {
		t.Fatalf("before the gap: %+v", c)
	}
	// 2: an event of the account strictly inside the window clears it; one in the stop's own second does not
	if !known(append(base(), other(t0+60))) || known(append(base(), other(t0+20.5))) || known(append(base(), other(t0+140.2))) {
		t.Fatal("evidence 2: delivered events inside the window")
	}
	// observed from the stream, not only the planted events
	evs := base()
	g := NewGaps(evs)
	g.Observe(other(t0 + 61))
	if c := before(t, RowsWithGaps(evs, g), "p2"); !*c.BeforeKnown {
		t.Fatal("evidence 2 from the stream")
	}
	// another account's events are no evidence
	o := other(t0 + 60)
	o.Account = "222222222222"
	if known(append(base(), o)) {
		t.Fatal("another account's event cleared the gap")
	}
	// 1: another trail started before the stop and not stopped before the end
	if !known(append(base(), trailEv("s2", t0-100, "StartLogging", "org"))) {
		t.Fatal("evidence 1: another trail logging")
	}
	// stopped in the window's last second: not logging over the whole window (a stop record strictly inside the
	// window would itself be a delivered event of the account, evidence 2)
	if known(append(base(), trailEv("s2", t0-100, "StartLogging", "org"), trailEv("x2", t0+140.5, "StopLogging", "org"))) {
		t.Fatal("evidence 1 with the other trail stopped before the window ends")
	}
	// 3: the stopped trail's creation is in the log and the account was recorded before it
	created := append(base(), other(t0-300), trailEv("mk", t0-200, "CreateTrail", "main"))
	if !known(created) {
		t.Fatal("evidence 3: events before the trail's creation")
	}
	if known(append(created, trailEv("x3", t0-100, "DeleteTrail", "org"))) {
		t.Fatal("evidence 3 with another trail deleted after that event")
	}
	// an open window (no restart): a write in the stop's own second touches it, and is no evidence itself (a write
	// strictly inside a window is a delivered event of the account, which clears it)
	open := append(slices.Clone(base()[:3]), write("p2", t0+20.7, bucket("update", "L1", policy...)))
	if known(open) || !known(append(base()[:3], write("p2", t0+21, bucket("update", "L1", policy...)))) {
		t.Fatal("an open window")
	}
	// a before set in the stop's second and read after the window touches it
	in := []*core.Ev{write("c1", t0, bucket("create", "L1")), trailEv("stop", t0+20, "StopLogging", "main"),
		write("p1", t0+20.2, bucket("update", "L1", policy...)), trailEv("start", t0+140, "StartLogging", "main"),
		write("p2", t0+260, bucket("update", "L1", policy...))}
	if known(in) || *before(t, Rows(in), "p1").BeforeKnown {
		t.Fatal("befores touching the window")
	}
}

// A coverage gap takes precedence over a same-second tie: the before is a gap, with no candidates (hub ADR-0002).
func TestTrailGapBeatsTie(t *testing.T) {
	alice, bob := bucket("update", "L1", policy...), bucket("update", "L1", policy...)
	bob.ActorRaw = "arn:y"
	rows := Rows([]*core.Ev{
		write("c1", t0, bucket("create", "L1")),
		trailEv("stop", t0+20, "StopLogging", "main"),
		trailEv("start", t0+140, "StartLogging", "main"),
		write("pa", t0+260.1, alice),
		write("pb", t0+260.6, bob),
	})
	for _, id := range []string{"pa", "pb"} {
		c := before(t, rows, id)
		if *c.BeforeKnown || c.BeforeCandidates != nil {
			t.Errorf("%s: %+v", id, c)
		}
	}
	// without the stop the same rows tie, with candidates
	rows = Rows([]*core.Ev{write("c1", t0, bucket("create", "L1")), write("pa", t0+260.1, alice), write("pb", t0+260.6, bob)})
	if c := before(t, rows, "pa"); !slices.Equal(c.BeforeCandidates, []string{"c1", "pb"}) {
		t.Fatalf("tie: %+v", c)
	}
	// a run that stops no trail needs no observing
	if NewGaps(nil).Any() || (*Gaps)(nil).Any() {
		t.Fatal("Any")
	}
}

// unplanned is a write of ordinary traffic (no timeline truth): a successful management call naming the bucket.
func unplanned(id string, ts float64, name string, extra map[string]any) *core.Ev {
	e := &core.Ev{TS: ts, Source: "aws.cloudtrail", Account: acct}
	e.Label.EventID = &id
	rec := map[string]any{"eventID": id, "eventName": name, "readOnly": false, "managementEvent": true, "recipientAccountId": acct,
		"resources": []any{map[string]any{"ARN": "arn:aws:s3:::b", "type": "AWS::S3::Bucket"}}}
	for k, v := range extra {
		rec[k] = v
	}
	e.Record = rec
	return e
}

var acl = []core.ChangePath{{Path: "AccessControlPolicy", Known: true}}

func aclChange() core.Change {
	c := bucket("update", core.LifetimePreWindow, acl...)
	c.SourceAction = "PutBucketAcl"
	return c
}

// revoked_key_used's last call makes a bucket public: a pre-window bucket that ordinary traffic (a Terraform
// apply, a hand change) also writes. The log names the bucket's lifetime by its first change, and the ACL the
// change replaces is the one the last earlier PutBucketAcl set, whether or not that write was planted. Reads,
// failed calls and other buckets' writes are not changes of this bucket.
func TestPreWindowLifetimeTakesUnplannedWrites(t *testing.T) {
	planted := []*core.Ev{
		write("p1", t0+1000, aclChange()),
		write("p2", t0+2000, aclChange()),
	}
	g := NewGaps(planted)
	stream := []*core.Ev{
		unplanned("r0", t0+10, "GetBucketAcl", map[string]any{"readOnly": true}),
		unplanned("f0", t0+20, "PutBucketAcl", map[string]any{"errorCode": "AccessDenied"}),
		unplanned("o0", t0+30, "PutBucketAcl", map[string]any{"resources": []any{map[string]any{"ARN": "arn:aws:s3:::other"}}}),
		unplanned("w1", t0+100, "PutBucketTagging", nil),
		unplanned("w2", t0+500, "PutBucketAcl", nil),
		planted[0],
		unplanned("w3", t0+1500, "PutBucketTagging", nil),
		planted[1],
	}
	for _, e := range stream {
		g.Observe(e)
	}
	if !g.Rebuild() {
		t.Fatal("an unplanned write before a planted pre-window change must rebuild the truth")
	}
	rows := RowsWithGaps(planted, g)
	want := UnknownStartPrefix + OccurredAt(stream[3])
	for _, r := range rows {
		if r.Incarnation != want {
			t.Errorf("%s: incarnation %s, want %s (the first unplanned write)", r.SourceEventID, r.Incarnation, want)
		}
	}
	if b := before(t, rows, "p1"); !*b.BeforeKnown || b.BeforeFrom != "w2" {
		t.Errorf("p1 before = known %v from %q, want the unplanned PutBucketAcl w2", *b.BeforeKnown, b.BeforeFrom)
	}
	if b := before(t, rows, "p2"); !*b.BeforeKnown || b.BeforeFrom != "p1" {
		t.Errorf("p2 before = known %v from %q, want p1 (a tagging write sets no ACL)", *b.BeforeKnown, b.BeforeFrom)
	}

	// Without unplanned writes the truth is what the planted events alone give.
	quiet := NewGaps(planted)
	for _, e := range planted {
		quiet.Observe(e)
	}
	if quiet.Rebuild() {
		t.Error("no unplanned write: nothing to rebuild")
	}
	rows = RowsWithGaps(planted, quiet)
	if want := UnknownStartPrefix + OccurredAt(planted[0]); rows[0].Incarnation != want {
		t.Errorf("incarnation %s, want %s", rows[0].Incarnation, want)
	}
	if b := before(t, rows, "p1"); *b.BeforeKnown {
		t.Errorf("p1 before known from %q, want unknown", b.BeforeFrom)
	}
}

func attachChange() core.Change {
	c := bucket("update", core.LifetimePreWindow, core.ChangePath{Path: "attachedPolicies", Known: true, Op: "add"})
	c.SourceAction = "AttachRolePolicy"
	return c
}

// T121: a routine DetachRolePolicy between two planted AttachRolePolicy calls on one role changed the attached
// policies, so the second attach's before is that detach, not the first attach. A detach of another kind of entity
// (DetachUserPolicy) writes another field and is not taken.
func TestPriorWriteTakesTheCounterpartCall(t *testing.T) {
	planted := []*core.Ev{
		write("a1", t0+1000, attachChange()),
		write("a2", t0+2000, attachChange()),
	}
	g := NewGaps(planted)
	for _, e := range []*core.Ev{
		planted[0],
		unplanned("d1", t0+1500, "DetachRolePolicy", nil),
		unplanned("u1", t0+1600, "DetachUserPolicy", nil),
		planted[1],
	} {
		g.Observe(e)
	}
	rows := RowsWithGaps(planted, g)
	if b := before(t, rows, "a2"); !*b.BeforeKnown || b.BeforeFrom != "d1" {
		t.Errorf("a2 before = known %v from %q, want the routine DetachRolePolicy d1", *b.BeforeKnown, b.BeforeFrom)
	}

	for name, want := range map[string]string{"AttachRolePolicy": "DetachRolePolicy", "DetachRolePolicy": "AttachRolePolicy",
		"PutBucketTagging": "DeleteBucketTagging", "DeleteBucketTagging": "PutBucketTagging",
		"AuthorizeSecurityGroupIngress": "RevokeSecurityGroupIngress", "DisassociateRouteTable": "AssociateRouteTable",
		"Deleted": "", "Put": "", "ListBuckets": "", "CreateBucket": ""} {
		if got := counterpart(name); got != want {
			t.Errorf("counterpart(%s) = %q, want %q", name, got, want)
		}
	}
}

// A routine AWS write carries its own truth row now. When it changes a pre-window bucket before a planted change,
// the planted row's before comes from the routine row through the row chain, the lifetime is named by the routine
// row, and the routine write is not taken a second time as a write without truth.
func TestRoutineRowGivesPlantedBefore(t *testing.T) {
	routine := unplanned("r1", t0+500, "PutBucketAcl", nil)
	routine.Label.Scenario = "baseline"
	ch := aclChange()
	ch.Kind = core.KindHandChange
	routine.Changes = []core.Change{ch}
	planted := write("p1", t0+1000, aclChange())
	truth := []*core.Ev{routine, planted}
	g := NewGaps(truth)
	for _, e := range truth {
		g.Observe(e)
	}
	if g.Rebuild() {
		t.Error("the routine write has its own row: nothing to rebuild")
	}
	rows := RowsWithGaps(truth, g)
	if len(rows) != 2 {
		t.Fatalf("%d rows, want 2", len(rows))
	}
	want := UnknownStartPrefix + OccurredAt(routine)
	for _, r := range rows {
		if r.Incarnation != want {
			t.Errorf("%s: incarnation %s, want %s (the routine row)", r.SourceEventID, r.Incarnation, want)
		}
	}
	if b := before(t, rows, "p1"); !*b.BeforeKnown || b.BeforeFrom != "r1" {
		t.Errorf("p1 before = known %v from %q, want the routine row r1", *b.BeforeKnown, b.BeforeFrom)
	}
	if rows[0].Kind != core.KindHandChange || rows[1].Kind != core.KindStory {
		t.Errorf("kinds %q, %q, want %q, %q", rows[0].Kind, rows[1].Kind, core.KindHandChange, core.KindStory)
	}
}
