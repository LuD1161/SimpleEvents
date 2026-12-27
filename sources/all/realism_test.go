package all

// Realism of the default baseline: the properties a detection's false-positive rate depends on. Changes follow
// the clock and never repeat an identical write back to back, organization changes are rare, benign lookalikes
// of the planted attacks exist at their configured rates without labels, and the break-glass role is only ever
// used in its own labelled scenario. The rates checked here are the defaults in internal/config/default.yaml.

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/cadence"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/engine"
	"github.com/LuD1161/SimpleEvents/internal/score"
	"github.com/LuD1161/SimpleEvents/internal/world"
	"github.com/LuD1161/SimpleEvents/sdk/apispec"
)

const (
	realismEnd = 1793491200.0 // 2026-11-01T00:00:00Z
	week       = 7 * 86400.0
)

// run generates n events over weeks weeks ending at realismEnd, with the given mix and scenarios.
func run(t *testing.T, seed int64, n int, weeks float64, mix []core.Weighted, scenarios []string) []core.Ev {
	t.Helper()
	plan := engine.Plan{Count: n, Start: realismEnd - weeks*week, End: realismEnd, Mix: mix, Scenarios: scenarios, PerScenario: 3}
	it, err := engine.Generate(core.Default, core.NewCtx(seed), plan)
	if err != nil {
		t.Fatal(err)
	}
	var out []core.Ev
	for _, e := range it {
		if !e.Label.Duplicate && !e.NoEvent { // a rejected call is a label with no record
			out = append(out, *e)
		}
	}
	return out
}

var defaultMix = []core.Weighted{{Name: "aws", Weight: 0.5}, {Name: "gcp", Weight: 0.25}, {Name: "okta", Weight: 0.25}}

var allMix = []core.Weighted{{Name: "aws", Weight: 0.5}, {Name: "gcp", Weight: 0.25}, {Name: "okta", Weight: 0.25},
	{Name: "github", Weight: 0.1}, {Name: "workspace", Weight: 0.1}}

func rec(e core.Ev) map[string]any { return e.Record.(map[string]any) }

func baselineWrite(e core.Ev) bool {
	return e.Label.Scenario == "baseline" && e.Label.Write != nil && *e.Label.Write
}

// apiRun reports an event of the AWS API coverage run (Label.Lookalike "api_run"): a CI job that replays a
// captured coverage run of one service. It is a replay, so the same write recurs with the same parameters, and
// its volume is the capture's: the checks on the routine traffic leave it out and count it apart.
func apiRun(e core.Ev) bool { return e.Label.Lookalike == "api_run" }

func canon(v any) string {
	b, _ := json.Marshal(v) // map keys marshal sorted, so equal values give equal strings
	return string(b)
}

// awsTarget is what an AWS write changes: the resource it lists, or the IAM user it names.
func awsTarget(r map[string]any) string {
	if rs, ok := r["resources"].([]any); ok && len(rs) > 0 {
		return rs[0].(map[string]any)["ARN"].(string)
	}
	if p, ok := r["requestParameters"].(map[string]any); ok && p["userName"] != nil {
		return fmt.Sprint(r["recipientAccountId"], ":user/", p["userName"])
	}
	return fmt.Sprint(r["recipientAccountId"], ":", r["eventName"])
}

// gcpPayload decodes a GCP record's protoPayload.
func gcpPayload(t *testing.T, r map[string]any) map[string]any {
	t.Helper()
	var p map[string]any
	if err := json.Unmarshal(r["protoPayload"].(json.RawMessage), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// An identical write (same call, same resource, same parameters) never follows itself on a resource: a
// policy is attached only while detached, a security group rule opened only while closed, a Lambda gets new
// code each deploy, a parameter a new version.
func TestNoIdenticalWriteRepeats(t *testing.T) {
	evs := run(t, 1, 60000, 1, defaultMix, nil)
	last := map[string]string{}
	toggles := map[string]string{} // resource+item -> last toggle verb
	writes := 0
	for _, e := range evs {
		// The API coverage run is left out: it replays a capture, in which the same call recurs as it is.
		if !baselineWrite(e) || apiRun(e) {
			continue
		}
		r := rec(e)
		var target, fp string
		switch e.Source {
		case "aws.cloudtrail":
			target = awsTarget(r)
			resp, _ := r["responseElements"].(map[string]any)
			// A service event names what it did in serviceEventDetails (the snapshot a volume came from): two of
			// them on the account are two writes.
			fp = fmt.Sprint(r["eventName"], canon(r["requestParameters"]), canon(r["serviceEventDetails"]), resp["version"])
			p, _ := r["requestParameters"].(map[string]any)
			name := r["eventName"].(string)
			switch name {
			case "AttachRolePolicy", "DetachRolePolicy", "AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress":
				item := fmt.Sprint(p["policyArn"], canon(p["ipPermissions"]))
				verb := strings.HasPrefix(name, "Attach") || strings.HasPrefix(name, "Authorize")
				k := target + "|" + item
				if prev, ok := toggles[k]; ok && prev == fmt.Sprint(verb) {
					t.Fatalf("%s twice in a row on %s %s without the opposite change", name, target, item)
				}
				toggles[k] = fmt.Sprint(verb)
			}
		case "gcp.audit":
			p := gcpPayload(t, r)
			// The response counts: a create that returns a new key (CreateServiceAccountKey) is a new state.
			// serviceData carries the change of a storage.setIamPermissions (its policy delta), whose request and
			// response are empty, so it is part of the state. A BigQuery entry carries its change in metadata (its
			// times aside, which differ on every entry).
			target, fp = p["resourceName"].(string), fmt.Sprint(p["methodName"], canon(p["request"]), canon(p["response"]), canon(p["serviceData"]),
				canon(untimed(p["metadata"])))
		default:
			continue
		}
		writes++
		if last[target] == fp {
			t.Fatalf("identical write repeated on %s: %s", target, fp)
		}
		last[target] = fp
	}
	if writes < 50 {
		t.Fatalf("only %d baseline writes in a week", writes)
	}
}

// count tallies baseline events by "source name".
func count(evs []core.Ev) map[string]int {
	out := map[string]int{}
	for _, e := range evs {
		if e.Label.Scenario != "baseline" {
			continue
		}
		r := rec(e)
		switch e.Source {
		case "aws.cloudtrail":
			if apiRun(e) { // counted apart: the routine traffic is what the bounds below are about
				out["aws api_run"]++
				if baselineWrite(e) {
					out["aws api_run writes"]++
				}
				continue
			}
			out["aws "+r["eventName"].(string)]++
			if baselineWrite(e) {
				out["aws writes"]++
			}
		case "gcp.audit":
			if baselineWrite(e) {
				out["gcp writes"]++
			}
		case "github.audit":
			out["github "+r["action"].(string)]++
		}
		out[e.Source]++
	}
	return out
}

// plannedStats is the cadence's own account of a run's planned sequences, by source and kind: what was planned
// in the window, what got a slot, what finished and what was dropped for want of slots.
func plannedStats(t *testing.T, n int) map[string]cadence.Stats {
	t.Helper()
	_, stats := generate(t, world.Default(), 1, engine.Plan{Count: n, Start: realismEnd - week, End: realismEnd, Mix: defaultMix, PerScenario: 3})
	out := map[string]cadence.Stats{}
	for _, s := range stats {
		out[s.Source] = s
	}
	return out
}

// Change volume is set by deploy cadence and per-person rates, not by -n: a 16-person company with three CI
// pipelines has a few deploys per pipeline per working day, so tens of sessions and around a hundred writes a
// week, whatever the event count.
func TestWeeklyChangeCounts(t *testing.T) {
	// The smaller run still gives every source the slots its planned changes need: at -n 20000 the gcp source's
	// max_share cap drops a planned sequence (generate -v asks for about 41000), which is -n leaving too few slots,
	// not change volume following -n.
	bigEvs, smallEvs := run(t, 1, 60000, 1, defaultMix, nil), run(t, 1, 45000, 1, defaultMix, nil)
	big, small := count(bigEvs), count(smallEvs)
	bigPlanned, smallPlanned := plannedStats(t, 60000), plannedStats(t, 45000)
	for _, c := range []struct {
		key    string
		lo, hi int
	}{
		{"aws AssumeRoleWithWebIdentity", 20, 90}, // 3 repositories x 3 deploys x 5 working days = 45 expected
		{"aws writes", 40, 300},
		{"gcp writes", 15, 200},
		{"aws ConsoleLogin", 1, math.MaxInt},
	} {
		if v := big[c.key]; v < c.lo || v > c.hi {
			t.Errorf("%s: %d a week, want %d to %d", c.key, v, c.lo, c.hi)
		}
	}
	if d := big["aws AssumeRoleWithWebIdentity"] - small["aws AssumeRoleWithWebIdentity"]; d < -3 || d > 3 {
		t.Errorf("aws AssumeRoleWithWebIdentity depends on -n: %d at 60000 events, %d at 45000", big["aws AssumeRoleWithWebIdentity"], small["aws AssumeRoleWithWebIdentity"])
	}
	// Every planned change gets its slots at both sizes, none dropped: that is what keeps the volume of planned
	// changes off -n. The write totals are not compared: they include the routine clickops (a person tagging a
	// bucket), which are drawn per slot like the reads, so their small counts move with -n and with the seed.
	for source, s := range bigPlanned {
		other, ok := smallPlanned[source]
		if !ok {
			t.Fatalf("no %s sequence at 45000 events", source)
		}
		byKind := map[string]cadence.KindStats{}
		for _, k := range other.Kinds {
			byKind[k.Kind] = k
		}
		if len(byKind) != len(s.Kinds) {
			t.Errorf("%s: %d kinds planned at 60000 events, %d at 45000", source, len(s.Kinds), len(byKind))
		}
		for _, k := range s.Kinds {
			if o := byKind[k.Kind]; k.Dropped != 0 || k.Started != k.Planned || o.Planned != k.Planned || o.Started != k.Started || o.Dropped != 0 {
				t.Errorf("%s %s: %+v at 60000 events, %+v at 45000; want the same sequences planned, each started, none dropped", source, k.Kind, k, o)
			}
		}
	}
	if share := float64(big["aws writes"]) / float64(big["aws.cloudtrail"]); share > 0.02 {
		t.Errorf("writes are %.1f%% of AWS baseline; reads should be the bulk", share*100)
	}
	// The read mix is not concentrated in a handful of APIs.
	var reads []int
	total := 0
	for k, v := range big {
		if strings.HasPrefix(k, "aws ") && k != "aws writes" {
			reads = append(reads, v)
			total += v
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(reads)))
	top := 0
	for _, v := range reads[:13] {
		top += v
	}
	if len(reads) < 30 || float64(top)/float64(total) > 0.65 {
		t.Errorf("AWS baseline: %d event names, the top 13 carry %.0f%%", len(reads), 100*float64(top)/float64(total))
	}
	// The API coverage run is planned work of its own (a background sequence, outside the counts above): at both
	// sizes a run is under way with its reads and its writes, and all of it is in the account that is not
	// production. A run that only renewed its session would show as reads alone. AWS Organizations' run is the
	// exception on two counts, and only its run gets them: its spec is far shorter than any other (61 records), so
	// its floor is its own length while every other run keeps the floor of the shortest other spec; and
	// Organizations refuses every write of a member account, so its run changes nothing and still attempts 27
	// writes of its 61 calls, which count as writes for it alone.
	const orgs = "organizations.amazonaws.com"
	staging := world.Default().AWSStaging
	lengths := apiRunLengths(t)
	shortest := math.MaxInt
	for src, n := range lengths {
		if src != orgs {
			shortest = min(shortest, n)
		}
	}
	for _, c := range []struct {
		name string
		evs  []core.Ev
	}{{"60000", bigEvs}, {"45000", smallEvs}} {
		var reads, writes, elsewhere int
		bySource := map[string]int{}
		for _, e := range c.evs {
			if !apiRun(e) {
				continue
			}
			r := rec(e)
			if r["recipientAccountId"] != staging {
				elsewhere++
			}
			src, _ := r["eventSource"].(string)
			if _, ok := lengths[src]; ok {
				bySource[src]++
			}
			ro, _ := r["readOnly"].(bool)
			if baselineWrite(e) || src == orgs && !ro && r["errorCode"] != nil {
				writes++
			} else {
				reads++
			}
		}
		// The run replays one service: the one whose eventSource most of its records name.
		run := ""
		for src, n := range bySource {
			if run == "" || n > bySource[run] || n == bySource[run] && src < run {
				run = src
			}
		}
		floor := shortest - 10 // less the session records, which are neither a read nor a write
		if run == orgs {
			floor = lengths[orgs] - 10
		}
		if run == "" || reads+writes < floor || writes*5 < reads+writes || elsewhere != 0 {
			t.Errorf("%s events: the API coverage run of %q emitted %d reads and %d writes (floor %d), %d of them outside the staging account",
				c.name, run, reads, writes, floor, elsewhere)
		}
	}
}

// apiRunLengths is the number of records in each captured API run, by the spec's eventSource, read from the
// embedded specs: a run under way in a generated week has got at least that far.
func apiRunLengths(t *testing.T) map[string]int {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "aws", "apidata", "[a-z]*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no captured API run: %v", err)
	}
	out := map[string]int{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		spec, err := apispec.Parse(raw)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		records := len(spec.Calls)
		for _, c := range spec.Calls {
			for _, a := range c.After {
				records += min(max(a.Count, 1), apispec.MaxRepeats)
			}
		}
		out[spec.Source] = records
	}
	return out
}

// Benign lookalikes of the planted attacks are present at their configured rates and carry no detections.
func TestLookalikes(t *testing.T) {
	const weeks = 8
	evs := run(t, 3, 160000, weeks, allMix, nil)
	w := world.Default()
	home := map[string]world.Location{}
	for _, p := range w.People {
		home[p.Email()] = p.Home
	}
	personDays := map[string]string{} // person|day -> network kind seen in Okta
	type seen struct {
		ts   float64
		city world.Location
	}
	lastSeen := map[string]seen{}
	trips := map[string]bool{}
	n := map[string]int{}
	type failure struct {
		ts        float64
		lookalike string
	}
	var prevFail = map[string]failure{}
	// A mistyped_password sequence's success follows its last failure by gap_seconds when the okta source has a
	// slot that soon; in a sparse run it waits for the next okta slot instead. A planned step waits for a slot at
	// most schedule.max_wait_minutes, so that plus the largest gap bounds how far apart the two can be.
	mistyped := w.Okta.Lookalikes.MistypedPassword
	mistypedBound := mistyped.GapSeconds.Max + w.Okta.Schedule.MaxWaitMinutes*60
	for _, e := range evs {
		if e.Label.Scenario != "baseline" || apiRun(e) { // a replay of a capture, checked apart: see apiRun
			continue
		}
		if len(e.Label.Detections) != 0 {
			t.Fatalf("baseline event with detections: %+v", e.Label)
		}
		r := rec(e)
		switch e.Source {
		case "okta.system_log":
			if e.Label.Attribution != nil && e.Label.Attribution.Kind == "none" {
				continue // a sign-in attempt from outside the company (outside_failed_sign_ins), not a person's own
			}
			act, _ := r["actor"].(map[string]any)
			if typ, _ := act["type"].(string); typ != "User" {
				continue // the actor is an app (e.g. a token grant's client app), not a person who travels
			}
			email, _ := act["alternateId"].(string)
			sc := r["securityContext"].(map[string]any)
			cl, _ := r["client"].(map[string]any)
			geo, _ := cl["geographicalContext"].(map[string]any)
			if geo == nil {
				continue
			}
			day := fmt.Sprint(email, "|", int64(e.TS/86400))
			kind := "home"
			if sc["isProxy"] == true {
				kind = sc["asOrg"].(string)
				if kind != "example-corp-vpn" && kind != "example-mobile" {
					t.Fatalf("baseline proxy sign-in from %v: only the corporate VPN and the mobile carrier are benign proxies", kind)
				}
			}
			if _, ok := personDays[day]; !ok || kind != "home" {
				personDays[day] = kind
			}
			city := geo["city"].(string)
			loc := world.Location{}
			for _, l := range w.Locations {
				if l.Name == city {
					loc = l
				}
			}
			if city != home[email].Name {
				trips[fmt.Sprint(email, "|", city)] = true
			}
			if prev, ok := lastSeen[email]; ok && prev.city.Name != loc.Name {
				km := world.DistanceKm(prev.city, loc)
				if hours := (e.TS - prev.ts) / 3600; km/math.Max(hours, 1e-9) > 900 {
					t.Fatalf("%s moved %.0f km in %.2f hours: impossible travel in the baseline", email, km, hours)
				}
			}
			lastSeen[email] = seen{e.TS, loc}
			switch r["eventType"] {
			case "user.mfa.factor.reset_all":
				n["mfa reset"]++
			case "user.mfa.factor.activate":
				n["mfa activate"]++
				if dev := r["device"].(map[string]any); dev["managed"] != true {
					t.Fatal("a helpdesk re-enrolment must come from the person's managed device")
				}
			case "user.session.start":
				if r["outcome"].(map[string]any)["result"] == "FAILURE" {
					prevFail[email] = failure{e.TS, e.Label.Lookalike}
				} else if f, ok := prevFail[email]; ok {
					// A labelled success counts only after a failure of the same sequence kind, within the bound
					// above: a sequence that lost its failures leaves its success uncounted, and the count falls
					// below the configured rate. An unlabelled pair still needs to be 300 s apart.
					sameSeq := e.Label.Lookalike == "mistyped_password" && f.lookalike == e.Label.Lookalike
					if (sameSeq && e.TS-f.ts <= mistypedBound) || (e.Label.Lookalike == "" && f.lookalike == "" && e.TS-f.ts < 300) {
						n["failed then success"]++
					}
					delete(prevFail, email)
				}
			}
		case "aws.cloudtrail":
			switch r["eventName"] {
			case "CreateUser":
				n["iam user"]++
				tags := canon(r["requestParameters"].(map[string]any)["tags"])
				if !strings.Contains(tags, `"owner"`) || !strings.Contains(tags, `"ticket"`) {
					t.Fatalf("service user without owner and ticket tags: %s", tags)
				}
				if ident := r["userIdentity"].(map[string]any); ident["type"] != "AssumedRole" {
					t.Fatalf("service user created by %v, want an IAM Identity Center session", ident["type"])
				}
			case "AttachUserPolicy":
				if p := r["requestParameters"].(map[string]any)["policyArn"]; strings.Contains(p.(string), "AdministratorAccess") {
					t.Fatal("baseline service user got AdministratorAccess")
				}
			}
		case "google.workspace":
			if r["events"].([]any)[0].(map[string]any)["name"] == "login_failure" {
				n["workspace failure"]++
			}
			for _, p := range r["events"].([]any)[0].(map[string]any)["parameters"].([]any) {
				if pm := p.(map[string]any); pm["name"] == "is_suspicious" && pm["boolValue"] == true {
					n["workspace flagged"]++ // benign re-authentications Google flags (workspace.baseline.flagged_reauth)
				}
			}
		case "github.audit":
			n["github "+r["action"].(string)]++
		}
	}
	kinds := map[string]int{}
	for _, k := range personDays {
		kinds[k]++
	}
	total := float64(len(personDays))
	for _, c := range []struct {
		name     string
		got      float64
		lo, hi   float64
		expected string
	}{
		{"VPN person-days", float64(kinds["example-corp-vpn"]) / total, 0.025, 0.09, "identities.vpn_days 0.05"},
		{"proxy-flagged carrier person-days", float64(kinds["example-mobile"]) / total, 0.005, 0.045, "identities.proxy_isp_days 0.02"},
		{"business trips per week", float64(len(trips)) / weeks, 0.75, 4, "identities.travel.trips_per_week 2"},
		{"helpdesk MFA resets per week", float64(n["mfa reset"]) / weeks, 2, 4, "okta.lookalikes.helpdesk_mfa_reset per_week 3"},
		{"service IAM users per week", float64(n["iam user"]) / weeks, 2, 4, "aws.lookalikes.service_iam_user per_week 3"},
		{"Workspace mistyped passwords per week", float64(n["workspace failure"]) / weeks, 1, 6, "workspace.lookalikes.mistyped_password per_week 3"},
		{"GitHub invitations per week", float64(n["github org.invite_member"]) / weeks, 0.1, 2, "github.events.org_invite_member per_month 3"},
	} {
		if c.got < c.lo || c.got > c.hi {
			t.Errorf("%s: %.3f, want %.3f to %.3f (%s)", c.name, c.got, c.lo, c.hi, c.expected)
		}
	}
	if n["workspace flagged"] == 0 {
		t.Error("no benign Workspace sign-in flagged is_suspicious: flagged_reauth 0.02 should give some")
	}
	if n["mfa activate"] != n["mfa reset"] || n["failed then success"] < 4*weeks {
		t.Errorf("lookalike sequences incomplete: %v", n)
	}
}

// A lazy rule (any Okta sign-in through a proxy is impossible travel) used to score precision 1.0, because the
// baseline had no benign proxies. Benign VPN and carrier sign-ins make it raise false positives, and since
// attackers also come through the carrier employees use and through ordinary broadband (attackers in the
// configuration), a rule on who owns the address (asOrg) is not perfect either: it misses some attacks. No
// single network field separates the planted attack from people.
func TestLazyProxyRuleHasFalsePositives(t *testing.T) {
	plan := engine.Plan{Count: 100000, Start: realismEnd - week, End: realismEnd, PerScenario: 30,
		Mix: []core.Weighted{{Name: "okta", Weight: 1}}, Scenarios: []string{"okta_suspicious_session"}}
	it, err := engine.Generate(core.Default, core.NewCtx(1), plan)
	if err != nil {
		t.Fatal(err)
	}
	var truth []core.Label
	var lazy, owner []score.Prediction
	for _, e := range it {
		truth = append(truth, e.Label)
		r := rec(*e)
		sc := r["securityContext"].(map[string]any)
		// The rules look at sign-ins that succeeded: a failed attempt from a hosting network (outside_failed_sign_ins,
		// credential stuffing noise) is no impossible travel.
		if r["eventType"] != "user.session.start" || e.Label.Duplicate || r["outcome"].(map[string]any)["result"] != "SUCCESS" {
			continue
		}
		id := *e.Label.EventID
		if sc["isProxy"] == true {
			lazy = append(lazy, score.Prediction{EventID: &id, Detections: []string{"okta_impossible_travel"}})
		}
		if !slices.Contains([]string{"example-corp-vpn", "example-mobile", "example-isp", "example-hotel-net"}, sc["asOrg"].(string)) {
			owner = append(owner, score.Prediction{EventID: &id, Detections: []string{"okta_impossible_travel"}})
		}
	}
	metric := func(p []score.Prediction, k string) float64 {
		d := score.Score(truth, p)["detections"].(map[string]any)["per_id"].(map[string]any)["okta_impossible_travel"].(map[string]any)
		v, _ := d[k].(float64)
		return v
	}
	if p, r := metric(lazy, "precision"), metric(lazy, "recall"); !(p < 1) || !(r < 1) || !(r > 0.5) {
		t.Fatalf("lazy proxy rule: precision %v recall %v, want precision below 1 and recall below 1 (but most attacks)", p, r)
	}
	if p, r := metric(owner, "precision"), metric(owner, "recall"); p != 1 || !(r < 1) || !(r > 0.5) {
		t.Fatalf("a rule on the address owner (asOrg) catches the hosting-provider attacks only: precision %v recall %v, want 1 and below 1", p, r)
	}
}

// People never touch the break-glass role in the baseline; using it is the labelled break_glass_used scenario.
func TestBreakGlass(t *testing.T) {
	evs := run(t, 2, 60000, 4, []core.Weighted{{Name: "aws", Weight: 1}}, []string{"break_glass_used"})
	labelled := 0
	for _, e := range evs {
		b, _ := json.Marshal(e.Record)
		uses := strings.Contains(string(b), "break-glass")
		if e.Label.Scenario == "baseline" && uses {
			t.Fatalf("baseline event touches the break-glass role: %s", b)
		}
		if e.Label.Scenario == "break_glass_used" && slices.Contains(e.Label.Detections, "break_glass_used") {
			labelled++
			issuer := rec(e)["userIdentity"].(map[string]any)["sessionContext"].(map[string]any)["sessionIssuer"].(map[string]any)
			if issuer["userName"] != "break-glass" || !*e.Label.Write {
				t.Fatalf("break_glass_used label on a write not made with the role: %s", b)
			}
		}
	}
	if labelled != 3 {
		t.Fatalf("%d labelled break-glass uses, want one per incident (3)", labelled)
	}
}

// untimed is v without its *Time keys (createTime, updateTime and the like), at every depth.
func untimed(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			if !strings.HasSuffix(k, "Time") {
				out[k] = untimed(e)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = untimed(e)
		}
		return out
	}
	return v
}
