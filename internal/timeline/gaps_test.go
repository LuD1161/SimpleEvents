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
func other(id string, ts float64) *core.Ev {
	e := ev("aws.cloudtrail", id, "", ts)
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
	if !known(append(base(), other("x", t0+60))) || known(append(base(), other("x", t0+20.5))) || known(append(base(), other("x", t0+140.2))) {
		t.Fatal("evidence 2: delivered events inside the window")
	}
	// observed from the stream, not only the planted events
	evs := base()
	g := NewGaps(evs)
	g.Observe(other("x", t0+61))
	if c := before(t, RowsWithGaps(evs, g), "p2"); !*c.BeforeKnown {
		t.Fatal("evidence 2 from the stream")
	}
	// another account's events are no evidence
	o := other("x", t0+60)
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
	created := append(base(), other("x", t0-300), trailEv("mk", t0-200, "CreateTrail", "main"))
	if !known(created) {
		t.Fatal("evidence 3: events before the trail's creation")
	}
	if known(append(created, trailEv("x3", t0-100, "DeleteTrail", "org"))) {
		t.Fatal("evidence 3 with another trail deleted after that event")
	}
	// an open window (no restart): a write in the stop's own second touches it, and is no evidence itself (a write
	// strictly inside a window is a delivered event of the account, which clears it)
	open := append(base()[:3], write("p2", t0+20.7, bucket("update", "L1", policy...)))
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
