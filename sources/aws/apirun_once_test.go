package aws

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// onceWorld is the default world with every captured run planned once (aws.events.api_run_once) in place of the
// drawn API runs.
func onceWorld(t *testing.T) *sdk.World {
	t.Helper()
	w, err := sdktest.NewWorld(func(c *cfg.Config) { c.AWS.Events.APIRun, c.AWS.Events.APIRunOnce = nil, true })
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// onceSpec is the planned object of aws.events.api_run_once in w's plan.
func onceSpec(t *testing.T, w *sdk.World) cadence.Spec {
	t.Helper()
	for _, sp := range plan(w) {
		if sp.Kind == "events.api_run_once" {
			return sp
		}
	}
	t.Fatal("aws.events.api_run_once plans nothing")
	return cadence.Spec{}
}

// With api_run_once the plan holds one run per captured service: at fixed times that start at the window's start,
// rise with the services' sorted order and stay inside the window, as background sequences that must finish. Left
// out, it plans none.
func TestAPIRunOncePlan(t *testing.T) {
	t.Parallel()
	for _, sp := range plan(sdktest.World()) {
		if sp.Kind == "events.api_run_once" {
			t.Fatal("the default configuration plans every captured run once")
		}
	}
	sp := onceSpec(t, onceWorld(t))
	if !sp.Background || !sp.MustFinish || sp.Fixed == nil {
		t.Fatalf("events.api_run_once: background %v, must finish %v, fixed %v", sp.Background, sp.MustFinish, sp.Fixed != nil)
	}
	start, stop := end-86400, end
	times := sp.Fixed(start, stop)
	if len(times) != len(apiCoverageServices()) {
		t.Fatalf("%d runs planned for %d captured and documented services", len(times), len(apiCoverageServices()))
	}
	if times[0] != start || !slices.IsSorted(times) || times[len(times)-1] >= stop {
		t.Errorf("run starts %v, want the window's start first, rising, all before its end", times)
	}
	if sp.Make(rand.New(rand.NewPCG(1, 2)), start, len(times)) != nil || sp.Make(rand.New(rand.NewPCG(1, 2)), start, -1) != nil {
		t.Error("a unit past the services planned a run")
	}
}

// Every planned run replays its service's whole capture once, in order and in the captured shape (as an API run
// does), service i of the sorted list for unit i, and carries the API run's lookalike label.
func TestAPIRunOnceReplaysEveryService(t *testing.T) {
	t.Parallel()
	w := onceWorld(t)
	sp := onceSpec(t, w)
	r := rand.New(rand.NewPCG(3, 4))
	for i, service := range apiCoverageServices() {
		seq := sp.Make(r, apiSweepStart, i)
		if seq == nil {
			t.Fatalf("%s: no run planned", service)
		}
		c := sdktest.Ctx(int64(i + 1))
		var evs []sdk.Ev
		for ts, n := float64(apiSweepStart), 0; ; n++ {
			if n > 100000 {
				t.Fatalf("%s: the run did not end", service)
			}
			e, gap, done := seq.Next(c, ts)
			if e.Record != nil {
				if e.Label.Lookalike != "api_run" {
					t.Fatalf("%s: record labelled %+v, want the api_run lookalike", service, e.Label)
				}
				evs = append(evs, e)
			}
			if done {
				break
			}
			ts += 12 + gap
		}
		// apiRunRecords checks the run opens with its CI session and emits every record of the spec once, in order;
		// with a slot every twelve seconds the session never needs renewing.
		if n := apiRunRecords(t, service, apiCoverageSpecSet()[service], evs, w.AWSStaging)[apiSessionKey+"AssumeRoleWithWebIdentity"]; n != 0 {
			t.Errorf("%s: %d renewed CI sessions, want none", service, n)
		}
	}
}

// onceCalls generates a day of AWS traffic alone (every other source off) with every captured run once, and
// returns the records the runs made, as service:eventName counts, and every record of the run in order.
func onceCalls(t *testing.T, seed int64) (map[string]int, []byte) {
	t.Helper()
	c := sdktest.Ctx(seed)
	c.World = onceWorld(t)
	it, err := sdktest.Generate(c, sdktest.Plan{Count: 14000, Start: end - 86400, End: end, Mix: []sdktest.Weighted{{Name: "aws", Weight: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	var all bytes.Buffer
	for _, e := range it {
		if e.NoEvent {
			continue
		}
		if e.Source != Kind {
			t.Fatalf("a %s event with every other source off", e.Source)
		}
		b, err := json.Marshal(e.Record)
		if err != nil {
			t.Fatal(err)
		}
		all.Write(append(b, '\n'))
		if e.Label.Lookalike == "api_run" {
			r := rec(*e)
			counts[hostPrefix(str(r, "eventSource"))+":"+str(r, "eventName")]++
		}
	}
	return counts, all.Bytes()
}

// A day with every captured run once holds each run's records exactly once: the calls the runs made, counted
// by name, are the sum of what one replay of each service makes, and every coverage call is among them. The
// same seed gives the same bytes; another seed other ones.
func TestAPIRunOnceCoversEveryCallOnce(t *testing.T) {
	t.Parallel()
	got, first := onceCalls(t, 1)
	want := map[string]int{}
	sp := onceSpec(t, onceWorld(t))
	for i, service := range apiCoverageServices() {
		seq := sp.Make(rand.New(rand.NewPCG(uint64(i+1), uint64(i+2))), apiSweepStart, i)
		if seq == nil {
			t.Fatalf("%s: no coverage run planned", service)
		}
		c := sdktest.Ctx(int64(i + 1))
		for ts, n := float64(apiSweepStart), 0; ; n++ {
			if n > 100000 {
				t.Fatalf("%s: coverage run did not end", service)
			}
			e, gap, done := seq.Next(c, ts)
			if e.Record != nil && e.Label.Lookalike == "api_run" {
				r := rec(e)
				want[hostPrefix(str(r, "eventSource"))+":"+str(r, "eventName")]++
			}
			if done {
				break
			}
			ts += 12 + gap
		}
	}
	for call, n := range want {
		if got[call] != n {
			t.Errorf("%s: %d records, want %d (one replay of every service)", call, got[call], n)
		}
	}
	for call, n := range got {
		if want[call] == 0 {
			t.Errorf("%s: %d records no replay makes", call, n)
		}
	}
	for _, u := range CallUses() {
		if u.Coverage && got[u.Call] == 0 {
			t.Errorf("coverage call %s is not in the output", u.Call)
		}
	}
	_, again := onceCalls(t, 1)
	if !bytes.Equal(first, again) {
		t.Error("the same seed gave different output")
	}
	if _, other := onceCalls(t, 2); bytes.Equal(first, other) {
		t.Error("another seed gave the same output")
	}
}
