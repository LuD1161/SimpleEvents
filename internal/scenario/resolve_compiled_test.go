package scenario

import (
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

func compileValid(t *testing.T, name string) *Compiled {
	t.Helper()
	r := checkPath(t, filepath.Join("testdata", "valid", name))
	if !r.OK() {
		t.Fatalf("want a valid file, got:\n%s", render(r))
	}
	cp := r.Compile()
	if cp == nil {
		t.Fatal("Compile returned nil for a valid file")
	}
	return cp
}

func resolveSeed(t *testing.T, cp *Compiled, seed uint64) *Compiled {
	t.Helper()
	out, err := cp.Resolve(rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)))
	if err != nil {
		t.Fatalf("seed %d: %v", seed, err)
	}
	return out
}

func countAction(cp *Compiled, action string) int {
	n := 0
	for _, e := range cp.Events {
		if e.Action == action {
			n++
		}
	}
	return n
}

// TestResolveValidCorpus: every valid file resolves for several seeds, and every index in the result points inside it.
func TestResolveValidCorpus(t *testing.T) {
	for _, f := range globScenarios(t, filepath.Join("testdata", "valid")) {
		t.Run(filepath.Base(f), func(t *testing.T) {
			r := checkPath(t, f)
			if !r.OK() {
				t.Fatalf("want no errors, got:\n%s", render(r))
			}
			cp := r.Compile()
			for seed := uint64(1); seed <= 8; seed++ {
				out := resolveSeed(t, cp, seed)
				if len(out.Events) == 0 {
					t.Fatalf("seed %d: no events", seed)
				}
				for _, e := range out.Events {
					if e.At < 0 || e.At >= len(out.Times) {
						t.Fatalf("seed %d: event %s at node %d of %d", seed, e.ID, e.At, len(out.Times))
					}
					for _, x := range []int{e.Actor, e.Credential, e.Caller} {
						if x >= len(out.Entities) {
							t.Fatalf("seed %d: event %s names entity %d of %d", seed, e.ID, x, len(out.Entities))
						}
					}
					for _, fv := range e.Fields {
						if fv.Choice || fv.Ent >= len(out.Entities) || fv.Ent < -1 {
							t.Fatalf("seed %d: event %s field %s unresolved: %+v", seed, e.ID, fv.Key, fv)
						}
					}
				}
			}
		})
	}
}

// TestResolveDeterministic: one random state gives one result; the Compiled itself is not changed by resolving.
func TestResolveDeterministic(t *testing.T) {
	for _, name := range []string{"s34_offboard_with_missed_cleanups.scenario.yaml", "ex2_revoked_key_used.scenario.yaml",
		"r3_case16_conditional_bucket_exposure_exfil.scenario.yaml", "r3_case09_slow_privilege_escalation.scenario.yaml"} {
		cp := compileValid(t, name)
		before := len(cp.Events)
		for seed := uint64(1); seed <= 5; seed++ {
			a, b := resolveSeed(t, cp, seed), resolveSeed(t, cp, seed)
			a.res, b.res = nil, nil
			if !reflect.DeepEqual(a, b) {
				t.Fatalf("%s seed %d: two resolves differ", name, seed)
			}
		}
		if len(cp.Events) != before {
			t.Fatalf("%s: Resolve changed the Compiled", name)
		}
	}
}

// TestResolvePickExactlyK: a pick of 2 from 15 leaves exactly 2 cleanups missed, whichever members it draws.
func TestResolvePickExactlyK(t *testing.T) {
	cp := compileValid(t, "s34_offboard_with_missed_cleanups.scenario.yaml")
	members := map[int]bool{}
	for seed := uint64(1); seed <= 20; seed++ {
		out := resolveSeed(t, cp, seed)
		missed, cleaned := countAction(out, "core.cleanup.missed"), countAction(out, "aws.iam.DeleteAccessKey")
		if missed != 2 || cleaned != 13 {
			t.Fatalf("seed %d: %d missed, %d cleaned; want 2 and 13", seed, missed, cleaned)
		}
		for _, e := range out.Events {
			if e.Action == "core.cleanup.missed" {
				members[e.Fields[0].Ent] = true
			}
		}
	}
	if len(members) < 4 {
		t.Fatalf("the pick drew only %d different keys over 20 seeds", len(members))
	}
}

// TestResolveSizesAndBool: a count drawn from 2..6 takes inner values, not only its bounds, and a bool variable
// with chance 0.3 turns its guarded event on and off.
func TestResolveSizesAndBool(t *testing.T) {
	cp := compileValid(t, "ex2_revoked_key_used.scenario.yaml")
	counts := map[int]bool{}
	pivots := 0
	const n = 200
	for seed := uint64(1); seed <= n; seed++ {
		out := resolveSeed(t, cp, seed)
		c := countAction(out, "aws.s3.ListBuckets")
		if c < 2 || c > 6 {
			t.Fatalf("seed %d: %d probes, want 2..6", seed, c)
		}
		counts[c] = true
		pivots += countAction(out, "aws.s3.PutBucketAcl")
	}
	if len(counts) != 5 {
		t.Fatalf("counts seen %v, want all of 2..6", counts)
	}
	if pivots < n/10 || pivots > n/2 {
		t.Fatalf("pivot occurred %d of %d times; want about 30%%", pivots, n)
	}
}

// TestResolveAttrAndOneOf: a when on an open attribute takes both branches over seeds, and an inline one_of draws
// each of its values.
func TestResolveAttrAndOneOf(t *testing.T) {
	cp := compileValid(t, "r3_case16_conditional_bucket_exposure_exfil.scenario.yaml")
	if !cp.Events[1].Conditional {
		t.Fatal("Compile should mark the unblock event as conditional")
	}
	seen := map[int]bool{}
	for seed := uint64(1); seed <= 40; seed++ {
		seen[countAction(resolveSeed(t, cp, seed), "aws.s3.DeleteBucketPublicAccessBlock")] = true
	}
	if !seen[0] || !seen[1] {
		t.Fatalf("unblock branch outcomes %v, want both", seen)
	}
	cp = compileValid(t, "r3_case09_slow_privilege_escalation.scenario.yaml")
	choice := false
	for _, e := range cp.Events {
		for _, f := range e.Fields {
			choice = choice || f.Choice
		}
	}
	if !choice {
		t.Fatal("Compile should mark the one_of field as a choice")
	}
	vals := map[string]bool{}
	for seed := uint64(1); seed <= 20; seed++ {
		for _, e := range resolveSeed(t, cp, seed).Events {
			for _, f := range e.Fields {
				if e.Action == "aws.iam.CreatePolicyVersion" && f.Key == "policy" {
					vals[f.Value] = true
				}
			}
		}
	}
	if !vals["read_all_s3"] || !vals["read_write_s3"] {
		t.Fatalf("one_of values seen %v", vals)
	}
}

// TestResolveConcurrent: Resolve is safe to call from several goroutines on one Compiled.
func TestResolveConcurrent(t *testing.T) {
	cp := compileValid(t, "ex2_revoked_key_used.scenario.yaml")
	var wg sync.WaitGroup
	for g := uint64(0); g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := uint64(0); i < 10; i++ {
				if _, err := cp.Resolve(rand.New(rand.NewPCG(g, i))); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
}

func TestResolveErrors(t *testing.T) {
	if _, err := (&Compiled{}).Resolve(rand.New(rand.NewPCG(1, 1))); err == nil {
		t.Fatal("want an error for a Compiled not made by Compile")
	}
	if _, err := compileValid(t, "ex1_key_creates_bucket.scenario.yaml").Resolve(nil); err == nil {
		t.Fatal("want an error for a nil random source")
	}
}
