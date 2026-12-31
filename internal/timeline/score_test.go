package timeline

import (
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// truthFixture is a small truth set with every kind of row the scorer grades: a bucket with two incarnations,
// two people sharing an address (a recycled email), a person across sources and an actor linked to them, and an
// actor that must not be linked to someone.
func truthFixture() []core.TimelineRow {
	t := true
	f := false
	pol := func(known *bool, from string) []core.TimelineChanged {
		return []core.TimelineChanged{{Path: "bucketPolicy", Known: true, BeforeKnown: known, BeforeFrom: from}}
	}
	b := func(id, at, action, inc string, ch []core.TimelineChanged, actor core.TimelineActor) core.TimelineRow {
		return core.TimelineRow{Source: "aws.cloudtrail", SourceEventID: id, Subject: "arn:aws:s3:::b", EntityKey: "aws:arn:aws:s3:::b",
			OccurredAt: at, Action: action, Incarnation: inc, Changed: ch, Actor: actor, Scenario: "change.s3_bucket_recreated"}
	}
	p := func(source, id, subject, key, action, scenario string) core.TimelineRow {
		return core.TimelineRow{Source: source, SourceEventID: id, Subject: subject, EntityKey: key, Action: action,
			Changed: []core.TimelineChanged{{Path: "status", Known: true, BeforeKnown: &f}}, Actor: core.TimelineActor{RawIdentity: "admin"}, Scenario: scenario}
	}
	sso := core.TimelineActor{RawIdentity: "arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_X/p@example.com", EntityKey: "person:P"}
	return []core.TimelineRow{
		b("b1", "2026-11-01T00:00:00Z", "create", "2026-11-01T00:00:00Z", nil, sso),
		b("b2", "2026-11-01T00:01:00Z", "update", "2026-11-01T00:00:00Z", pol(&t, "b1"), sso),
		b("b3", "2026-11-01T00:02:00Z", "delete", "2026-11-01T00:00:00Z", nil, sso),
		b("b4", "2026-11-01T00:03:00Z", "create", "2026-11-01T00:03:00Z", nil, sso),
		b("b5", "2026-11-01T00:04:00Z", "update", "2026-11-01T00:03:00Z", pol(&t, "b4"), core.TimelineActor{RawIdentity: "arn:assumed-role/support-ops/a@example.com", MustNotLink: "person:A"}),
		p("okta.system_log", "o1", "00uA", "person:A", "delete", "change.recycled_email"),
		p("google.workspace", "w1", "a@example.com", "person:A", "delete", "change.recycled_email"),
		p("okta.system_log", "o2", "00uB", "person:B", "create", "change.recycled_email"),
		p("google.workspace", "w2", "a@example.com", "person:B", "create", "change.recycled_email"),
		p("okta.system_log", "o3", "00uP", "person:P", "create", "change.person_connected_later"),
		p("github.audit", "g1", "p-login", "person:P", "update", "change.person_connected_later"),
	}
}

// asPredictions copies truth rows the way a perfect tool would write them, under its own key names.
func asPredictions(rows []core.TimelineRow) []core.TimelineRow {
	out := slices.Clone(rows)
	for i := range out {
		out[i].EntityKey = "tool:" + out[i].EntityKey
		if out[i].Actor.EntityKey != "" {
			out[i].Actor.EntityKey = "tool:" + out[i].Actor.EntityKey
		}
		out[i].Actor.MustNotLink, out[i].Scenario, out[i].Incident = "", "", ""
		out[i].Changed = slices.Clone(out[i].Changed)
	}
	return out
}

func find(rows []core.TimelineRow, id, subject string) int {
	return slices.IndexFunc(rows, func(r core.TimelineRow) bool { return r.SourceEventID == id && r.Subject == subject })
}

func TestScorePerfect(t *testing.T) {
	for name, pr := range map[string][]core.TimelineRow{"truth itself": truthFixture(), "own keys": asPredictions(truthFixture())} {
		r := Score(truthFixture(), pr)
		for _, m := range []string{"row_precision", "row_recall", "row_f1", "action_accuracy", "incarnation_accuracy", "before_accuracy", "actor_link_accuracy"} {
			if r.Metrics[m] != 1 {
				t.Errorf("%s: %s = %v, want 1", name, m, r.Metrics[m])
			}
		}
		for _, m := range []string{"missed", "extra", "wrong_merges", "wrong_splits", "incarnation_errors", "before_errors", "self_asserted_links", "actor_links_wrong"} {
			if r.Metrics[m] != 0 {
				t.Errorf("%s: %s = %v, want 0", name, m, r.Metrics[m])
			}
		}
		if r.ActorCorrect != 4 || r.Incarnations != 5 || r.Befores != 8 {
			t.Errorf("%s: actor %d, incarnations %d, befores %d", name, r.ActorCorrect, r.Incarnations, r.Befores)
		}
	}
}

func TestScoreReusedKeyExpectedActorAndForbiddenActor(t *testing.T) {
	truth := truthFixture()
	idx := find(truth, "b5", "arn:aws:s3:::b")
	truth[idx].Actor.EntityKey = "person:B"
	truth[idx].Actor.MustNotLink = "person:A"

	perfect := Score(truth, asPredictions(truth))
	if perfect.Metrics["actor_links_wrong"] != 0 {
		t.Fatalf("correct medium-confidence role-chain actor counted wrong: %v", perfect.Metrics["actor_links_wrong"])
	}

	wrong := asPredictions(truth)
	wrong[idx].Actor.EntityKey = "tool:person:A"
	got := Score(truth, wrong)
	if got.Metrics["actor_links_wrong"] != 1 {
		t.Fatalf("reused-key first actor should count as wrong, got %v", got.Metrics["actor_links_wrong"])
	}
}

// Each mutation is one known error; all of them together are counted exactly, each where it belongs.
func TestScoreMutations(t *testing.T) {
	truth := truthFixture()
	type mut struct {
		name string
		f    func([]core.TimelineRow) []core.TimelineRow
		want map[string]float64
	}
	set := func(id, subject string, f func(*core.TimelineRow)) func([]core.TimelineRow) []core.TimelineRow {
		return func(p []core.TimelineRow) []core.TimelineRow { f(&p[find(p, id, subject)]); return p }
	}
	muts := []mut{
		{"drop a row", func(p []core.TimelineRow) []core.TimelineRow {
			i := find(p, "b4", "arn:aws:s3:::b")
			return slices.Delete(p, i, i+1)
		}, map[string]float64{"missed": 1}},
		{"extra subject on a truth event", func(p []core.TimelineRow) []core.TimelineRow {
			x := p[find(p, "b2", "arn:aws:s3:::b")]
			x.Subject = "arn:aws:s3:::other"
			return append(p, x)
		}, map[string]float64{"extra": 1}},
		{"a re-delivery written twice", func(p []core.TimelineRow) []core.TimelineRow {
			return append(p, p[find(p, "b3", "arn:aws:s3:::b")])
		}, map[string]float64{"extra": 1}},
		{"wrong action", set("b3", "arn:aws:s3:::b", func(r *core.TimelineRow) { r.Action = "update" }), map[string]float64{"action_errors": 1}},
		{"recreated bucket merged into its first incarnation", set("b5", "arn:aws:s3:::b", func(r *core.TimelineRow) { r.Incarnation = "2026-11-01T00:00:00Z" }),
			map[string]float64{"incarnation_errors": 1}},
		{"recycled address merges two people", func(p []core.TimelineRow) []core.TimelineRow {
			p[find(p, "o2", "00uB")].EntityKey = "tool:person:A"
			p[find(p, "w2", "a@example.com")].EntityKey = "tool:person:A"
			return p
		}, map[string]float64{"wrong_merges": 1}},
		{"connected later split", set("g1", "p-login", func(r *core.TimelineRow) { r.EntityKey = "tool:person:P2" }), map[string]float64{"wrong_splits": 1}},
		{"before claimed known", set("o1", "00uA", func(r *core.TimelineRow) { k := true; r.Changed[0].BeforeKnown = &k }), map[string]float64{"before_errors": 1}},
		{"tie decided the other way", set("b5", "arn:aws:s3:::b", func(r *core.TimelineRow) { r.Changed[0].BeforeFrom = "b2" }), map[string]float64{"before_from_errors": 1}},
		{"self-asserted session linked", set("b5", "arn:aws:s3:::b", func(r *core.TimelineRow) { r.Actor.EntityKey = "tool:person:A" }),
			map[string]float64{"self_asserted_links": 1, "actor_links_wrong": 1}},
		{"SSO actor not linked", set("b1", "arn:aws:s3:::b", func(r *core.TimelineRow) { r.Actor.EntityKey = "" }), map[string]float64{"actor_links_missing": 1}},
	}
	counts := []string{"missed", "extra", "action_errors", "wrong_merges", "wrong_splits", "incarnation_errors", "before_errors",
		"before_from_errors", "actor_links_missing", "actor_links_wrong", "self_asserted_links"}
	total := map[string]float64{}
	all := asPredictions(truth)
	for _, m := range muts {
		r := Score(truth, m.f(asPredictions(truth)))
		for _, c := range counts {
			if r.Metrics[c] != m.want[c] {
				t.Errorf("%s: %s = %v, want %v", m.name, c, r.Metrics[c], m.want[c])
			}
			total[c] += m.want[c]
		}
		all = m.f(all)
	}
	r := Score(truth, all)
	for _, c := range counts {
		if r.Metrics[c] != total[c] {
			t.Errorf("all mutations: %s = %v, want %v", c, r.Metrics[c], total[c])
		}
	}
	if r.Merges[0] != "tool:person:A holds person:A + person:B" || r.Splits[0] != "person:P split into tool:person:P + tool:person:P2" {
		t.Errorf("merges %v, splits %v", r.Merges, r.Splits)
	}
	out := Render(r)
	for _, want := range []string{"missed 1", "wrong merges 1  wrong splits 1", "merge: tool:person:A holds person:A + person:B", "self-asserted links 1", "change.recycled_email"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
}

func TestScoreUnscoredAndEmpty(t *testing.T) {
	pr := append(asPredictions(truthFixture()), core.TimelineRow{Source: "aws.cloudtrail", SourceEventID: "baseline-1", Subject: "arn:x", EntityKey: "k", Action: "update"})
	if r := Score(truthFixture(), pr); r.UnscoredRows != 1 || r.Metrics["row_precision"] != 1 {
		t.Fatalf("routine rows must not be scored: %+v", r)
	}
	r := Score(truthFixture(), nil)
	if r.Missed != 11 || !slices.Contains(r.MetricsNA, "row_precision") || !slices.Contains(r.MetricsNA, "action_accuracy") || r.Metrics["row_recall"] != 0 {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(Render(r), "precision n/a") {
		t.Fatal(Render(r))
	}
}

func TestGates(t *testing.T) {
	r := Score(truthFixture(), nil)
	fails := CheckGates(r, []Gate{{"row_recall", 0.5}, {"row_precision", 1}, {"no_such", 1}}, []Gate{{"missed", 0}, {"wrong_merges", 0}})
	if len(fails) != 4 || !strings.Contains(fails[0], "under") || !strings.Contains(fails[1], "n/a") || !strings.Contains(fails[2], "unknown metric") ||
		!strings.Contains(fails[3], "over") {
		t.Fatalf("%q", fails)
	}
	if f := CheckGates(Score(truthFixture(), truthFixture()), []Gate{{"row_f1", 1}}, []Gate{{"wrong_merges", 0}}); len(f) != 0 {
		t.Fatalf("%q", f)
	}
}

func TestSameIncarnation(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"pre-window", "pre-window", true},
		{"2026-11-01T00:00:00Z", "2026-11-01T00:00:00.000Z", true},
		{"2026-11-01T00:00:00.123Z", "2026-11-01T00:00:00.123456Z", true},
		{"2026-11-01T00:00:00Z", "2026-11-01T00:00:01Z", false},
		{"unknown-start:2026-11-01T00:00:00Z", "unknown-start:2026-11-01T00:00:00.000Z", true},
		{"unknown-start:2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z", false},
		{"pre-window", "", false},
	} {
		if got := sameIncarnation(c.a, c.b); got != c.same {
			t.Errorf("%q vs %q: %v", c.a, c.b, got)
		}
	}
}

// TestScoreMoreSpecificPaths: a prediction that names the changed part under the truth's path (code/s3Key for
// code) matches it and is counted as more specific; a parent path or a sibling with the same prefix does not.
func TestScoreMoreSpecificPaths(t *testing.T) {
	yes, no := true, false
	row := func(ch ...core.TimelineChanged) core.TimelineRow {
		return core.TimelineRow{Source: "aws.cloudtrail", SourceEventID: "e1", Subject: "fn", EntityKey: "aws:fn", Action: "update", Changed: ch}
	}
	truth := []core.TimelineRow{row(core.TimelineChanged{Path: "code", Known: true, BeforeKnown: &yes, BeforeFrom: "e0"})}
	for _, tc := range []struct {
		name               string
		pred               []core.TimelineChanged
		beforeErr, opErr   int
		moreSpecific, from int
	}{
		{"exact", []core.TimelineChanged{{Path: "code", BeforeKnown: &yes}}, 0, 0, 0, 0},
		{"descendant", []core.TimelineChanged{{Path: "code/s3Key", BeforeKnown: &yes}}, 0, 0, 1, 0},
		{"two descendants", []core.TimelineChanged{{Path: "code/s3Key", BeforeKnown: &yes}, {Path: "code/s3Bucket", BeforeKnown: &yes}}, 0, 0, 1, 0},
		{"descendant disagrees", []core.TimelineChanged{{Path: "code/s3Key", BeforeKnown: &yes}, {Path: "code/s3Bucket", BeforeKnown: &no}}, 1, 0, 1, 0},
		{"descendant wrong row", []core.TimelineChanged{{Path: "code/s3Key", BeforeKnown: &yes, BeforeFrom: "zz"}}, 0, 0, 1, 1},
		{"descendant wrong op", []core.TimelineChanged{{Path: "code/s3Key", BeforeKnown: &yes, Op: "add"}}, 0, 1, 1, 0},
		{"sibling", []core.TimelineChanged{{Path: "code2", BeforeKnown: &yes}}, 1, 0, 0, 0},
		{"parent", []core.TimelineChanged{{Path: "co", BeforeKnown: &yes}}, 1, 0, 0, 0},
		{"empty remainder", []core.TimelineChanged{{Path: "code/", BeforeKnown: &yes}}, 1, 0, 0, 0},
	} {
		r := Score(truth, []core.TimelineRow{row(tc.pred...)})
		if r.BeforeErrors != tc.beforeErr || r.OpErrors != tc.opErr || r.MoreSpecific != tc.moreSpecific || r.BeforeFromErrs != tc.from {
			t.Errorf("%s: before %d op %d more specific %d before_from %d", tc.name, r.BeforeErrors, r.OpErrors, r.MoreSpecific, r.BeforeFromErrs)
		}
	}
	// the truth's child path is not matched by a prediction of its parent
	child := []core.TimelineRow{row(core.TimelineChanged{Path: "code/s3Key", BeforeKnown: &yes})}
	if r := Score(child, []core.TimelineRow{row(core.TimelineChanged{Path: "code", BeforeKnown: &yes})}); r.BeforeErrors != 1 || r.MoreSpecific != 0 {
		t.Errorf("parent for child: %+v", r)
	}
	// an empty truth path matches nothing, not every predicted path
	if got := predictedPaths([]core.TimelineChanged{{Path: "code"}, {Path: "/x"}}, ""); got != nil {
		t.Errorf("empty path: %+v", got)
	}
	// a row holding a path and a path under it (which no writer produces): one predicted path stands for both
	nested := []core.TimelineRow{row(core.TimelineChanged{Path: "code", BeforeKnown: &yes}, core.TimelineChanged{Path: "code/s3Key", BeforeKnown: &yes})}
	if r := Score(nested, []core.TimelineRow{row(core.TimelineChanged{Path: "code/s3Key", BeforeKnown: &yes})}); r.BeforeErrors != 0 || r.MoreSpecific != 1 {
		t.Errorf("nested truth paths: %+v", r)
	}
	if !strings.Contains(Render(Score(truth, []core.TimelineRow{row(core.TimelineChanged{Path: "code/s3Key", BeforeKnown: &yes})})), "paths named more specifically 1") {
		t.Error("render misses the more-specific count")
	}
}
