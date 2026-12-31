package aws

// The model-built record shapes of sdk/ctmodel against what SimpleEvents already emits.
//
// Two comparisons. Both log every mismatch; the first fails when a protocol's rules place fewer captured keys
// than its floor, the second is report-only (it fails only if nothing was compared):
//
//   - TestCTModelRulesAgainstCapturedRuns reads the API run specs (apidata/, the record shapes of real coverage
//     runs) and counts how many of their requestParameters and responseElements keys the protocol rules place.
//     It is the evidence for the rules, and a floor keeps a change to them from placing fewer.
//   - TestCTModelOverlapHandWritten compares every hand-written record (the generated stream without the API
//     runs' replayed records) for a service sdk/ctmodel covers with the model, key by key.

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk/ctmodel"
)

type ctRunStep struct {
	Op       string          `json:"op"`
	API      string          `json:"api"`
	Service  string          `json:"service"`
	Params   json.RawMessage `json:"params"`
	Response json.RawMessage `json:"response"`
	Error    string          `json:"error"`
	After    []ctRunStep     `json:"after"`
}

type ctRunSpec struct {
	Service string                     `json:"service"`
	Source  string                     `json:"source"`
	Shapes  map[string]json.RawMessage `json:"shapes"`
	Before  []ctRunStep                `json:"before"`
	Calls   []ctRunStep                `json:"calls"`
}

// shapeOf resolves a step's params or response: a shape id, or null.
func (s *ctRunSpec) shapeOf(raw json.RawMessage) map[string]any {
	var id string
	if json.Unmarshal(raw, &id) != nil || id == "" {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(s.Shapes[id], &m) != nil {
		return nil
	}
	return m
}

func ctCountKeys(v any) int {
	n := 0
	switch t := v.(type) {
	case map[string]any:
		for _, x := range t {
			n += 1 + ctCountKeys(x)
		}
	case []any:
		for _, x := range t {
			n += ctCountKeys(x)
		}
	}
	return n
}

type ctRuleStats struct{ keys, missed int }

// ctRuleFloors is the share of captured keys (in percent) each protocol's rules must keep placing: the measured
// share when the rules were written, rounded down. A key the rules miss counts once, without its children.
var ctRuleFloors = map[string]float64{
	"ec2 request": 98, "ec2 response": 98.5, "json request": 97, "json response": 95, "query request": 99,
	"query response": 98.5, "rest-json request": 98, "rest-json response": 98.5, "rest-xml request": 99, "rest-xml response": 99,
}

func TestCTModelRulesAgainstCapturedRuns(t *testing.T) {
	entries, err := fs.ReadDir(apiSpecFiles, "apidata")
	if err != nil {
		t.Fatal(err)
	}
	stats := map[string]*ctRuleStats{}
	mism := map[string]int{}
	ops := map[string]bool{}
	for _, e := range entries {
		raw, err := apiSpecFiles.ReadFile("apidata/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		var spec ctRunSpec
		if err := json.Unmarshal(raw, &spec); err != nil {
			t.Fatal(err)
		}
		var steps []ctRunStep
		for _, c := range append(spec.Before, spec.Calls...) {
			steps = append(steps, c)
			steps = append(steps, c.After...)
		}
		for _, st := range steps {
			src := spec.Source
			if st.API != "" {
				src = st.API
			}
			if st.Service != "" {
				continue // a service's own record (its role, a service event), not a call of the API
			}
			m, err := ctmodel.Load(src)
			if err != nil {
				continue
			}
			if _, ok := m.OperationFor(st.Op); !ok {
				continue
			}
			ops[src+":"+st.Op] = true
			for _, side := range []struct {
				name string
				rec  map[string]any
				fn   func(string, string, map[string]any) ([]ctmodel.Mismatch, error)
			}{{"request", spec.shapeOf(st.Params), ctmodel.CheckRequest}, {"response", spec.shapeOf(st.Response), ctmodel.CheckResponse}} {
				if side.rec == nil || (side.name == "response" && st.Error != "") {
					continue
				}
				got, err := side.fn(src, st.Op, side.rec)
				if err != nil {
					t.Fatal(err)
				}
				k := m.Protocol + " " + side.name
				if stats[k] == nil {
					stats[k] = &ctRuleStats{}
				}
				stats[k].keys += ctCountKeys(side.rec)
				stats[k].missed += len(got)
				for _, x := range got {
					mism[fmt.Sprintf("%s %s %s %s", src, st.Op, side.name, x)]++
				}
			}
		}
	}
	keys := make([]string, 0, len(stats))
	for k := range stats {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s := stats[k]
		share := 100 * float64(s.keys-s.missed) / float64(max(s.keys, 1))
		t.Logf("%-20s keys %6d  placed %6d  (%.1f%%)", k, s.keys, s.keys-s.missed, share)
		if floor, ok := ctRuleFloors[k]; !ok || share < floor {
			t.Errorf("%s: the rules place %.1f%% of the captured keys, below the floor %.1f%%", k, share, floor)
		}
	}
	t.Logf("%d captured operations of %d services checked", len(ops), len(ctmodel.Services()))
	lines := make([]string, 0, len(mism))
	for k := range mism {
		lines = append(lines, k)
	}
	sort.Strings(lines)
	for _, l := range lines {
		t.Logf("captured mismatch: %s", l)
	}
	if len(ops) == 0 {
		t.Fatal("no captured operation was checked against a model")
	}
}

func TestCTModelOverlapHandWritten(t *testing.T) {
	suffix := regexp.MustCompile(`\d{8}(v\d+)?$`)
	seen := map[string]bool{}
	mism := map[string]bool{}
	calls := 0
	for _, e := range run(t, 20000, 5, 2) {
		if e.Label.Lookalike == "api_run" {
			continue // replayed from a captured run, compared in TestCTModelRulesAgainstCapturedRuns
		}
		r := rec(e)
		if r["eventType"] == "AwsServiceEvent" {
			continue // a service's own event (a default VPC for a new Region), no API call
		}
		src, _ := r["eventSource"].(string)
		name, _ := r["eventName"].(string)
		m, err := ctmodel.Load(src)
		if err != nil {
			continue
		}
		op := suffix.ReplaceAllString(name, "")
		if _, ok := m.OperationFor(op); !ok {
			mism[fmt.Sprintf("%s %s: no operation of that name in the model", src, name)] = true
			continue
		}
		key := src + ":" + op
		if !seen[key] {
			calls++
		}
		seen[key] = true
		if _, isErr := r["errorCode"]; isErr {
			continue
		}
		for _, side := range []struct {
			name, field string
			fn          func(string, string, map[string]any) ([]ctmodel.Mismatch, error)
		}{{"request", "requestParameters", ctmodel.CheckRequest}, {"response", "responseElements", ctmodel.CheckResponse}} {
			body, ok := r[side.field].(map[string]any)
			if !ok {
				continue
			}
			got, err := side.fn(src, op, body)
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range got {
				mism[fmt.Sprintf("%s %s %s %s", src, op, side.name, x)] = true
			}
		}
	}
	lines := make([]string, 0, len(mism))
	for k := range mism {
		lines = append(lines, k)
	}
	sort.Strings(lines)
	t.Logf("%d hand-written calls of covered services compared; %d mismatching keys", calls, len(lines))
	for _, l := range lines {
		t.Logf("overlap mismatch: %s", l)
	}
	if calls == 0 {
		t.Fatal("no hand-written record of a covered service was compared")
	}
}
