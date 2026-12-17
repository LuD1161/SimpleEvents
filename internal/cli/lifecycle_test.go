package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/sanity"
)

// lifecycleConfig writes the default configuration with each from/to replacement applied, and returns its path.
func lifecycleConfig(t *testing.T, replace ...string) string {
	t.Helper()
	b := config.DefaultYAML()
	for i := 0; i+1 < len(replace); i += 2 {
		if !bytes.Contains(b, []byte(replace[i])) {
			t.Fatalf("config has no %q", replace[i])
		}
		b = bytes.Replace(b, []byte(replace[i]), []byte(replace[i+1]), 1)
	}
	p := filepath.Join(t.TempDir(), "lifecycle.yaml")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// fastRotation is a rotation every few hours with short overlaps and quick deletes: many transitions in a week.
// left_active_share stays at its default, so leftover keys and their cleanups are part of every run.
var fastRotation = []string{
	"rotate: {per_month: 0.33}", "rotate: {per_day: 4}",
	"overlap_hours: {min: 1, max: 72}", "overlap_hours: {min: 0.5, max: 3}",
	"disable_to_delete_days: {min: 1, max: 14}", "disable_to_delete_days: {min: 0.05, max: 0.3}",
	"stale_caller_share: 0.05", "stale_caller_share: 0.3",
	"stale_lag_hours: {min: 1, max: 48}", "stale_lag_hours: {min: 1, max: 6}",
	"leftover_cleanup_days: {min: 0, max: 7}", "leftover_cleanup_days: {min: 0.05, max: 0.5}",
}

type lcRun struct{ events, labels, truth []byte }

func genLifecycle(t *testing.T, cfg string, seed, n int, extra ...string) lcRun {
	t.Helper()
	dir := t.TempDir()
	ev, lb, tr := filepath.Join(dir, "e.jsonl"), filepath.Join(dir, "l.jsonl"), filepath.Join(dir, "t.jsonl")
	args := append([]string{"generate", "-n", fmt.Sprint(n), "--seed", fmt.Sprint(seed), "--end", fixed, "--config", cfg,
		"-o", ev, "--labels", lb, "--timeline-truth", tr, "-q"}, extra...)
	if r := runDefault(t, t.Context(), nil, args...); r.code != 0 {
		t.Fatalf("generate exit %d: %s", r.code, r.err)
	}
	read := func(p string) []byte {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return lcRun{read(ev), read(lb), read(tr)}
}

// parse turns a run's files into what sanity.CheckLifecycle reads: events paired with their labels in order (the
// labels file has one row per emitted event, plus NoEvent rows with no event), every label, and the truth rows.
func (r lcRun) parse(t *testing.T) ([]core.Ev, []core.Label, []sanity.LifecycleTruthRow) {
	t.Helper()
	var labels []core.Label
	sc := bufio.NewScanner(bytes.NewReader(r.labels))
	sc.Buffer(nil, 1<<24)
	for sc.Scan() {
		var l core.Label
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatal(err)
		}
		labels = append(labels, l)
	}
	lines := bytes.Split(bytes.TrimSuffix(r.events, []byte("\n")), []byte("\n"))
	var evs []core.Ev
	i := 0
	for _, l := range labels {
		if l.EventID == nil {
			continue
		}
		if i >= len(lines) {
			t.Fatal("more event labels than events")
		}
		evs = append(evs, core.Ev{Source: l.Source, Record: json.RawMessage(lines[i]), Label: l})
		i++
	}
	if i != len(lines) {
		t.Fatalf("%d events, %d event labels", len(lines), i)
	}
	var truth []sanity.LifecycleTruthRow
	sc = bufio.NewScanner(bytes.NewReader(r.truth))
	sc.Buffer(nil, 1<<24)
	for sc.Scan() {
		var row sanity.LifecycleTruthRow
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		truth = append(truth, row)
	}
	return evs, labels, truth
}

func countNames(evs []core.Ev) map[string]int {
	out := map[string]int{}
	for _, e := range evs {
		var rec struct {
			EventName         string         `json:"eventName"`
			RequestParameters map[string]any `json:"requestParameters"`
		}
		if err := json.Unmarshal(e.Record.(json.RawMessage), &rec); err != nil || e.Label.Duplicate {
			continue
		}
		name := rec.EventName
		if name == "UpdateAccessKey" && rec.RequestParameters["status"] == "Inactive" {
			name = "disable"
		}
		out[name]++
	}
	return out
}

func lifecycleViolations(rep sanity.LifecycleReport) []sanity.Violation {
	var out []sanity.Violation
	for _, v := range rep.Violations {
		switch v.Rule {
		case sanity.RuleL1NoDeadSuccess, sanity.RuleL2LogReplay, sanity.RuleL3OneRecord, sanity.RuleL5TwoKeys, sanity.RuleLeaverActs, sanity.RuleL4Outcome:
			out = append(out, v)
		}
	}
	return out
}

// gateSeeds is how many seeds a lifecycle gate checks: one under -race, which multiplies a 20,000 event run's time
// about fifteenfold. CI runs internal/cli under -race for coverage and again without it for the gates in full.
func gateSeeds(n int) int {
	if raceOn {
		return 1
	}
	return n
}

// The lifecycle gate: with every scenario planted (--scenarios all), 50 seeds at 100,000 events give no L1, L2,
// L3 or L5 violation, at the default settings and with a high rotation rate. The fast-rotation runs must also hold
// at least 5 creates, 5 disables and 5 deletes each. One more run, at seed 1, has allow_unverified_outcomes on and
// checks L4 with the opt-in. About 10M events in all, so it runs only with
// SIMPLE_EVENTS_LIFECYCLE_GATE=1 (and is skipped under -short); every other run checks 3 seeds at 20,000 events.
func TestLifecycleGate(t *testing.T) {
	seeds, n := gateSeeds(3), 20000
	if os.Getenv("SIMPLE_EVENTS_LIFECYCLE_GATE") == "1" {
		if testing.Short() {
			t.Skip("the 50-seed gate does not run under -short")
		}
		seeds, n = 50, 100000
	}
	for _, mode := range []struct {
		name string
		cfg  string
		fast bool
	}{{"default", lifecycleConfig(t), false}, {"fast", lifecycleConfig(t, fastRotation...), true}} {
		for seed := 1; seed <= seeds; seed++ {
			t.Run(fmt.Sprintf("%s/seed%d", mode.name, seed), func(t *testing.T) {
				t.Parallel()
				evs, labels, truth := genLifecycle(t, mode.cfg, seed, n, "--scenarios", "all").parse(t)
				rep := sanity.CheckLifecycle(evs, labels, truth)
				if v := lifecycleViolations(rep); len(v) > 0 {
					t.Fatalf("%d violations, first %v", len(v), v[:min(5, len(v))])
				}
				names := countNames(evs)
				stale, rejected := 0, 0
				for _, l := range labels {
					if l.NoEvent == nil || l.NoEvent.Reason != core.ReasonAuthRejected {
						continue
					}
					switch {
					case l.Incident != nil:
						rejected++ // a dead try inside an incident: labelled with it, carries no noise
						if l.Noise != "" {
							t.Errorf("an incident's dead try is marked noise: %+v", l)
						}
					default:
						stale++
						if l.Noise == "" || len(l.Detections) > 0 {
							t.Errorf("a stale caller's dead use must be noise with no detection: %+v", l)
						}
					}
				}
				cleanups := 0
				for _, r := range truth {
					if r.Cause == "cleanup" {
						cleanups++
					}
				}
				t.Logf("%s seed %d: %d events, creates %d, disables %d, deletes %d (cleanups %d), stale dead uses %d, incident dead tries %d, keys %d, signed %d",
					mode.name, seed, len(evs), names["CreateAccessKey"], names["disable"], names["DeleteAccessKey"], cleanups, stale, rejected, rep.Keys, rep.SignedSuccesses)
				if mode.fast && (names["CreateAccessKey"] < 5 || names["disable"] < 5 || names["DeleteAccessKey"] < 5) {
					t.Errorf("too few lifecycle records: %v", names)
				}
				if rejected == 0 {
					t.Error("no incident dead try: revoked_key_used was not planted")
				}
			})
		}
	}
	// With allow_unverified_outcomes on, dead calls to services the capture did not probe are kept and labelled as
	// assumed; L4 accepts exactly those, and every other rule still holds.
	t.Run("unverified/seed1", func(t *testing.T) {
		t.Parallel()
		cfg := lifecycleConfig(t, append([]string{"allow_unverified_outcomes: false", "allow_unverified_outcomes: true"}, fastRotation...)...)
		evs, labels, truth := genLifecycle(t, cfg, 1, n, "--scenarios", "all").parse(t)
		c := sanity.NewLifecycleChecker()
		c.AllowUnverifiedOutcomes = true
		if v := lifecycleViolations(c.Check(evs, labels, truth)); len(v) > 0 {
			t.Fatalf("%d violations, first %v", len(v), v[:min(5, len(v))])
		}
		assumed := 0
		for _, l := range labels {
			if l.NoEvent != nil && l.NoEvent.Reason == core.ReasonAuthRejected && strings.Contains(l.NoEvent.Change, "outcome assumed") {
				assumed++
			}
		}
		if assumed == 0 {
			t.Fatal("no dead call with an assumed outcome: the run does not exercise the opt-in")
		}
		if v := lifecycleViolations(sanity.CheckLifecycle(evs, labels, truth)); len(v) == 0 {
			t.Fatal("with the opt-in off, the checker accepts assumed outcomes")
		}
		t.Logf("unverified seed 1: %d events, %d dead calls with an assumed outcome", len(evs), assumed)
	})
}

// L6: the same seed and configuration give the same bytes, with every scenario planted; the planned baseline
// changes are the same at any -n.
func TestLifecycleDeterminism(t *testing.T) {
	t.Parallel()
	on := lifecycleConfig(t, fastRotation...)
	a, b := genLifecycle(t, on, 7, 20000, "--scenarios", "all"), genLifecycle(t, on, 7, 20000, "--scenarios", "all")
	if !bytes.Equal(a.events, b.events) || !bytes.Equal(a.labels, b.labels) || !bytes.Equal(a.truth, b.truth) {
		t.Fatal("same seed, different bytes")
	}
	lifecycleRows := func(r lcRun) string {
		var out []string
		for _, l := range strings.Split(string(r.truth), "\n") {
			if strings.Contains(l, `"cause"`) || strings.Contains(l, `"pre_window"`) {
				out = append(out, l)
			}
		}
		return strings.Join(out, "\n")
	}
	small, big := genLifecycle(t, on, 7, 20000, "--scenarios", "none"), genLifecycle(t, on, 7, 40000, "--scenarios", "none")
	if lifecycleRows(small) == "" || lifecycleRows(small) != lifecycleRows(big) {
		t.Fatalf("the planned changes depend on -n:\n%s\n---\n%s", lifecycleRows(small), lifecycleRows(big))
	}
}

// L7 on real output: dropping or moving one pinned lifecycle record of a generated run is caught by L1 or L2.
func TestLifecycleMutationOnGeneratedRun(t *testing.T) {
	t.Parallel()
	r := genLifecycle(t, lifecycleConfig(t, fastRotation...), 3, 20000, "--scenarios", "all")
	evs, labels, truth := r.parse(t)
	if v := lifecycleViolations(sanity.CheckLifecycle(evs, labels, truth)); len(v) > 0 {
		t.Fatalf("clean run has violations: %v", v)
	}
	tried := 0
	for _, e := range evs {
		raw := string(e.Record.(json.RawMessage))
		lifecycleRecord := strings.Contains(raw, `"eventName":"UpdateAccessKey"`) || strings.Contains(raw, `"eventName":"DeleteAccessKey"`)
		if e.Label.Duplicate || !lifecycleRecord {
			continue
		}
		var mutated []core.Ev // drop it, and any re-delivery of it
		for _, x := range evs {
			if *x.Label.EventID != *e.Label.EventID {
				mutated = append(mutated, x)
			}
		}
		by := map[string]int{}
		for _, v := range sanity.CheckLifecycle(mutated, labels, truth).Violations {
			by[v.Rule]++
		}
		if by[sanity.RuleL1NoDeadSuccess]+by[sanity.RuleL2LogReplay] == 0 {
			t.Errorf("dropping %s not caught", raw[:min(200, len(raw))])
		}
		if tried++; tried == 4 {
			break
		}
	}
	if tried == 0 {
		t.Fatal("no lifecycle record to corrupt")
	}
}

// Short windows keep working: with every scenario planted, windows of 1 s, 10 s, 10 min, 1 h, 1 d and 7 d all exit
// 0. A scenario whose minimum scale the window cannot hold (revoked_key_used) is left out with a warning; the
// others shrink. Naming such a scenario in a window too short for it fails instead.
func TestShortWindowsWithAllScenarios(t *testing.T) {
	const endAt = "2026-11-01T00:00:00Z"
	for _, w := range []struct {
		name  string
		start string
	}{
		{"1s", "2026-10-31T23:59:59Z"}, {"10s", "2026-10-31T23:59:50Z"}, {"10m", "2026-10-31T23:50:00Z"},
		{"1h", "2026-10-31T23:00:00Z"}, {"1d", "2026-10-31T00:00:00Z"}, {"7d", "2026-10-25T00:00:00Z"},
	} {
		t.Run(w.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			r := runDefault(t, t.Context(), nil, "generate", "-n", "20000", "--seed", "3", "--start", w.start, "--end", endAt,
				"--scenarios", "all", "-o", filepath.Join(dir, "e.jsonl"), "--labels", filepath.Join(dir, "l.jsonl"))
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.err)
			}
			if w.name == "10m" && !strings.Contains(r.err, "revoked_key_used-1: the window allows scale") {
				t.Errorf("no left-out warning for revoked_key_used in a 10 min window: %s", r.err)
			}
		})
	}
	dir := t.TempDir()
	r := runDefault(t, t.Context(), nil, "generate", "-n", "2000", "--seed", "3", "--start", "2026-10-31T23:50:00Z", "--end", endAt,
		"--scenarios", "revoked_key_used", "-o", filepath.Join(dir, "e.jsonl"))
	if r.code != 2 || !strings.Contains(r.err, "cannot plant revoked_key_used-1") {
		t.Fatalf("named scenario in a short window: exit %d: %s", r.code, r.err)
	}
}

// A named scenario whose incident finds no free subject is left out with a warning and a telemetry record, and the
// run goes on: on seed 7, revoked_key_used-5 of six finds no free user. It leaves no label behind.
// --strict-subjects restores the hard failure.
func TestNamedScenarioWithoutFreeSubject(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	labels, tel := filepath.Join(dir, "l.jsonl"), filepath.Join(dir, "t.json")
	args := []string{"generate", "--end", "2026-12-01T00:00:00Z", "--seed", "7", "-n", "5000", "--days", "30",
		"--scenarios", "revoked_key_used", "--per-scenario", "6", "-o", filepath.Join(dir, "e.jsonl")}
	r := runDefault(t, t.Context(), nil, append(args, "--labels", labels, "--telemetry", tel)...)
	if r.code != 0 || !strings.Contains(r.err, "warning: left out 1 of 6 incidents: revoked_key_used-5: no subject is free") {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	lb, err := os.ReadFile(labels)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(lb), `"revoked_key_used-5"`) || !strings.Contains(string(lb), `"revoked_key_used-6"`) {
		t.Error("labels: want none for the left-out revoked_key_used-5 and some for revoked_key_used-6")
	}
	var doc struct {
		Placement struct {
			Placed           int                                 `json:"placed"`
			LeftOut          int                                 `json:"left_out"`
			LeftOutIncidents []struct{ Incident, Reason string } `json:"left_out_incidents"`
		} `json:"placement"`
	}
	tb, err := os.ReadFile(tel)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(tb, &doc); err != nil {
		t.Fatal(err)
	}
	if p := doc.Placement; p.Placed != 5 || p.LeftOut != 1 || len(p.LeftOutIncidents) != 1 || p.LeftOutIncidents[0].Incident != "revoked_key_used-5" || p.LeftOutIncidents[0].Reason != "no_subject" {
		t.Errorf("telemetry placement: %s", tb)
	}
	r = runDefault(t, t.Context(), nil, append(args, "--strict-subjects")...)
	if r.code != 2 || !strings.Contains(r.err, "cannot plant revoked_key_used-5") {
		t.Fatalf("--strict-subjects: exit %d: %s", r.code, r.err)
	}
}
