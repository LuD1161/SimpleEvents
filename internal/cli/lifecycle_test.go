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

// lifecycleConfig writes the default configuration with the hidden identities.lifecycle block added, enabled as
// given, with each from/to replacement applied, and returns its path.
func lifecycleConfig(t *testing.T, enabled bool, replace ...string) string {
	t.Helper()
	b, err := config.WithLifecycle(config.DefaultYAML(), enabled)
	if err != nil {
		t.Fatal(err)
	}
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
		case sanity.RuleL1NoDeadSuccess, sanity.RuleL2LogReplay, sanity.RuleL3OneRecord, sanity.RuleL5TwoKeys:
			out = append(out, v)
		}
	}
	return out
}

// The M1 gate: with lifecycles on, --scenarios none and a high rotation rate, 50 seeds at 100,000 events give no
// L1, L2, L3 or L5 violation, and each run has at least 5 creates, 5 disables and 5 deletes. About 5M events in
// all, so it runs only with SIMPLE_EVENTS_LIFECYCLE_GATE=1 (and is skipped under -short); every other run checks
// 3 seeds at 20,000 events.
func TestLifecycleGate(t *testing.T) {
	seeds, n := 3, 20000
	if os.Getenv("SIMPLE_EVENTS_LIFECYCLE_GATE") == "1" {
		if testing.Short() {
			t.Skip("the 50-seed gate does not run under -short")
		}
		seeds, n = 50, 100000
	}
	cfg := lifecycleConfig(t, true, fastRotation...)
	for seed := 1; seed <= seeds; seed++ {
		t.Run(fmt.Sprint("seed", seed), func(t *testing.T) {
			t.Parallel()
			evs, labels, truth := genLifecycle(t, cfg, seed, n, "--scenarios", "none").parse(t)
			rep := sanity.CheckLifecycle(evs, labels, truth)
			if v := lifecycleViolations(rep); len(v) > 0 {
				t.Fatalf("%d violations, first %v", len(v), v[:min(5, len(v))])
			}
			names := countNames(evs)
			dead := 0
			for _, l := range labels {
				if l.NoEvent != nil && l.NoEvent.Reason == core.ReasonAuthRejected {
					dead++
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
			t.Logf("seed %d: %d events, creates %d, disables %d, deletes %d (cleanups %d), dead uses %d, keys %d, signed %d",
				seed, len(evs), names["CreateAccessKey"], names["disable"], names["DeleteAccessKey"], cleanups, dead, rep.Keys, rep.SignedSuccesses)
			if names["CreateAccessKey"] < 5 || names["disable"] < 5 || names["DeleteAccessKey"] < 5 {
				t.Errorf("too few lifecycle records: %v", names)
			}
		})
	}
}

// L6: the same seed and configuration give the same bytes with lifecycles on; the planned changes are the same at
// any -n; a lifecycle block with enabled: false changes nothing.
func TestLifecycleDeterminism(t *testing.T) {
	on := lifecycleConfig(t, true, fastRotation...)
	a, b := genLifecycle(t, on, 7, 20000), genLifecycle(t, on, 7, 20000)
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
	big := genLifecycle(t, on, 7, 40000)
	if lifecycleRows(a) == "" || lifecycleRows(a) != lifecycleRows(big) {
		t.Fatalf("the planned changes depend on -n:\n%s\n---\n%s", lifecycleRows(a), lifecycleRows(big))
	}
	off := lifecycleConfig(t, false, fastRotation...)
	x := genLifecycle(t, off, 7, 20000, "--scenarios", "all")
	dir := t.TempDir()
	ev, lb := filepath.Join(dir, "e.jsonl"), filepath.Join(dir, "l.jsonl")
	if r := runDefault(t, t.Context(), nil, "generate", "-n", "20000", "--seed", "7", "--end", fixed, "-o", ev, "--labels", lb, "-q", "--scenarios", "all"); r.code != 0 {
		t.Fatal(r.err)
	}
	ye, _ := os.ReadFile(ev)
	yl, _ := os.ReadFile(lb)
	if !bytes.Equal(x.events, ye) || !bytes.Equal(x.labels, yl) {
		t.Fatal("enabled: false changed the output")
	}
}

// L7 on real output: dropping or moving one pinned lifecycle record of a generated run is caught by L1 or L2.
func TestLifecycleMutationOnGeneratedRun(t *testing.T) {
	r := genLifecycle(t, lifecycleConfig(t, true, fastRotation...), 3, 20000, "--scenarios", "none")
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
