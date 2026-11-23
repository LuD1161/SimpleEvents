package poison

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/cli"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/engine"
	_ "github.com/LuD1161/SimpleEvents/internal/sources/example"
	"github.com/LuD1161/SimpleEvents/internal/sources/github"
	"github.com/LuD1161/SimpleEvents/internal/sources/workspace"
)

// stub is a minimal source for the registry the foreign-record class draws from.
type stub struct{ kind string }

func (s stub) Name() string                    { return strings.Split(s.kind, ".")[0] }
func (s stub) Kind() string                    { return s.kind }
func (stub) DefaultWeight() float64            { return 0 }
func (stub) Scenarios() []core.Scenario        { return nil }
func (stub) Retime(*core.Ev, float64, float64) {}
func (s stub) Baseline(_ *core.Ctx, ts float64) core.Ev {
	return core.Ev{TS: ts, Source: s.kind, Record: map[string]any{"foreign": s.kind}}
}

func registry(kinds ...string) *core.Registry {
	r := &core.Registry{}
	for _, k := range kinds {
		r.Register(stub{k})
	}
	return r
}

// Hand-built minimal records shaped like the real ones, so these tests do not depend on the source ports.
func good(kind string) (*core.Ev, map[string]any) {
	id := "id-1"
	var rec map[string]any
	switch kind {
	case kindAWS:
		rec = map[string]any{"eventVersion": "1.08", "eventID": id, "eventTime": "2026-11-01T00:00:00Z",
			"userIdentity":      map[string]any{"type": "IAMUser", "arn": "arn:aws:iam::111111111111:user/priya.sharma"},
			"requestParameters": nil, "sourceIPAddress": "203.0.113.5", "userAgent": "aws-cli/2"}
	case kindGCP:
		rec = map[string]any{"insertId": id, "timestamp": "2026-11-01T00:00:00Z",
			"protoPayload": map[string]any{"methodName": "v1.compute.instances.insert",
				"requestMetadata": map[string]any{"callerIp": "203.0.113.5"}}}
	case kindOkta:
		rec = map[string]any{"uuid": id, "published": "2026-11-01T00:00:00Z", "actor": map[string]any{"id": "x"},
			"client": map[string]any{"ipAddress": "203.0.113.5"}, "displayMessage": "hi"}
	default:
		rec = map[string]any{"id": id, "n": 12345678901234567}
	}
	e := &core.Ev{TS: 1.7e9, Source: kind, Record: rec, Account: "111111111111", Region: "r", Log: "l",
		Label: core.Label{EventID: &id, Source: kind, Scenario: "baseline"}}
	return e, rec
}

type produced struct {
	reason string
	raw    string
	rec    map[string]any // nil when invalid JSON
	out    engine.Out
}

func collect(t *testing.T, reg *core.Registry, kind string, names []string, n int) map[string][]produced {
	t.Helper()
	c := core.NewCtx(7)
	in := New(reg, c, 1, names)
	by := map[string][]produced{}
	for i := 0; i < n; i++ {
		e, rec := good(kind)
		before, _ := json.Marshal(rec)
		outs := in.Inject(c, e, rec)
		if len(outs) != 1 {
			t.Fatalf("rate 1 must inject exactly one record, got %d", len(outs))
		}
		after, _ := json.Marshal(rec)
		if !bytes.Equal(before, after) {
			t.Fatal("injector mutated the good record")
		}
		o := outs[0]
		l := o.Ev.Label
		if l.Scenario != "poison" || l.Poison == "" || l.DerivedFrom != "id-1" || l.Source != kind || len(l.Detections) != 0 {
			t.Fatalf("bad label %+v", l)
		}
		p := produced{reason: l.Poison, out: o}
		var b []byte
		switch v := o.Rendered.(type) {
		case string:
			b = []byte(v)
		default:
			b, _ = json.Marshal(v)
		}
		p.raw = string(b)
		var m map[string]any
		if json.Unmarshal(b, &m) == nil {
			p.rec = m
		}
		by[l.Poison] = append(by[l.Poison], p)
	}
	return by
}

func keys(m map[string][]produced) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func wantClasses(t *testing.T, by map[string][]produced, want ...string) {
	t.Helper()
	for _, w := range want {
		if len(by[w]) == 0 {
			t.Errorf("class %s never produced; got %v", w, keys(by))
		}
	}
	if len(by) != len(want) {
		t.Errorf("got %v, want exactly %v", keys(by), want)
	}
}

func eachID(t *testing.T, ps []produced, id *string) {
	t.Helper()
	for _, p := range ps {
		got := p.out.Ev.Label.EventID
		if (id == nil) != (got == nil) || (id != nil && *got != *id) {
			t.Fatalf("%s: label event_id %v, want %v", p.reason, got, id)
		}
	}
}

func TestAWSClasses(t *testing.T) {
	by := collect(t, registry(kindAWS, kindGCP), kindAWS, []string{"aws"}, 600)
	wantClasses(t, by, "truncated_json", "missing_event_id", "wrong_source_record", "event_time_is_int",
		"user_identity_is_string", "event_version_drift_0.9", "event_version_drift_1.99",
		"oversized_request_parameters", "duplicate_event_id_mutated_payload")
	for _, p := range by["truncated_json"] {
		if p.rec != nil || !strings.HasPrefix(p.raw, "{") {
			t.Fatalf("truncated line parses or is not a prefix: %q", p.raw)
		}
		if _, ok := p.out.Rendered.(string); !ok {
			t.Fatal("truncated output must be a string")
		}
	}
	eachID(t, by["truncated_json"], nil)
	eachID(t, by["missing_event_id"], nil)
	eachID(t, by["wrong_source_record"], nil)
	id := "id-1"
	eachID(t, by["event_time_is_int"], &id)
	eachID(t, by["duplicate_event_id_mutated_payload"], &id)
	for _, p := range by["missing_event_id"] {
		if _, ok := p.rec["eventID"]; ok {
			t.Fatal("eventID still present")
		}
	}
	for _, p := range by["wrong_source_record"] {
		if p.rec["foreign"] != kindGCP {
			t.Fatalf("not a gcp record: %v", p.rec)
		}
	}
	for _, p := range by["event_time_is_int"] {
		if _, ok := p.rec["eventTime"].(float64); !ok || strings.Contains(p.raw, `"eventTime":"`) {
			t.Fatalf("eventTime not a number: %s", p.raw)
		}
	}
	for _, p := range by["user_identity_is_string"] {
		if p.rec["userIdentity"] != "arn:aws:iam::111111111111:user/priya.sharma" {
			t.Fatal(p.rec["userIdentity"])
		}
	}
	for _, v := range []string{"0.9", "1.99"} {
		if p := by["event_version_drift_"+v]; p[0].rec["eventVersion"] != v {
			t.Fatal(p[0].rec["eventVersion"])
		}
	}
	for _, p := range by["oversized_request_parameters"] {
		pad := p.rec["requestParameters"].(map[string]any)["padding"].(string)
		if len(pad) <= 256*1024 {
			t.Fatal(len(pad))
		}
	}
	for _, p := range by["duplicate_event_id_mutated_payload"] {
		if p.rec["eventID"] != "id-1" || p.rec["userAgent"] != "mutated-replay/1.0" || p.rec["sourceIPAddress"] == "203.0.113.5" ||
			!strings.HasPrefix(p.rec["sourceIPAddress"].(string), "198.51.100.") {
			t.Fatal(p.rec)
		}
	}
}

func TestGCPClasses(t *testing.T) {
	by := collect(t, registry(kindAWS, kindGCP), kindGCP, []string{"gcp"}, 600)
	wantClasses(t, by, "truncated_json", "missing_event_id", "wrong_source_record", "event_time_is_int",
		"proto_payload_is_string", "oversized_request", "duplicate_event_id_mutated_payload")
	for _, p := range by["missing_event_id"] {
		if _, ok := p.rec["insertId"]; ok {
			t.Fatal("insertId still present")
		}
	}
	for _, p := range by["wrong_source_record"] {
		if p.rec["foreign"] != kindAWS {
			t.Fatal(p.rec)
		}
	}
	for _, p := range by["event_time_is_int"] {
		if _, ok := p.rec["timestamp"].(float64); !ok {
			t.Fatal(p.raw)
		}
	}
	for _, p := range by["proto_payload_is_string"] {
		if p.rec["protoPayload"] != "authenticationInfo" {
			t.Fatal(p.rec)
		}
	}
	for _, p := range by["oversized_request"] {
		pad := p.rec["protoPayload"].(map[string]any)["request"].(map[string]any)["padding"].(string)
		if len(pad) <= 256*1024 {
			t.Fatal(len(pad))
		}
	}
	for _, p := range by["duplicate_event_id_mutated_payload"] {
		pp := p.rec["protoPayload"].(map[string]any)
		if p.rec["insertId"] != "id-1" || pp["methodName"] != "v1.compute.instances.insert.mutated" ||
			!strings.HasPrefix(pp["requestMetadata"].(map[string]any)["callerIp"].(string), "198.51.100.") {
			t.Fatal(p.rec)
		}
	}
}

func TestOktaClasses(t *testing.T) {
	by := collect(t, registry(kindAWS, kindOkta), kindOkta, []string{"okta"}, 600)
	wantClasses(t, by, "truncated_json", "missing_event_id", "wrong_source_record", "event_time_is_int",
		"actor_is_string", "oversized_debug_context", "duplicate_event_id_mutated_payload")
	for _, p := range by["missing_event_id"] {
		if _, ok := p.rec["uuid"]; ok {
			t.Fatal("uuid still present")
		}
	}
	for _, p := range by["wrong_source_record"] {
		if p.rec["foreign"] != kindAWS {
			t.Fatal(p.rec)
		}
	}
	for _, p := range by["event_time_is_int"] {
		if _, ok := p.rec["published"].(float64); !ok {
			t.Fatal(p.raw)
		}
	}
	for _, p := range by["actor_is_string"] {
		if p.rec["actor"] != "priya.sharma@example.com" {
			t.Fatal(p.rec)
		}
	}
	for _, p := range by["oversized_debug_context"] {
		pad := p.rec["debugContext"].(map[string]any)["debugData"].(map[string]any)["padding"].(string)
		if len(pad) <= 256*1024 {
			t.Fatal(len(pad))
		}
	}
	for _, p := range by["duplicate_event_id_mutated_payload"] {
		if p.rec["uuid"] != "id-1" || p.rec["displayMessage"] != "mutated replay" ||
			!strings.HasPrefix(p.rec["client"].(map[string]any)["ipAddress"].(string), "198.51.100.") {
			t.Fatal(p.rec)
		}
	}
}

func TestForeignOnlyInSingleSourceRunsWithTheOtherSourceLinked(t *testing.T) {
	// mixed run: no foreign records
	by := collect(t, registry(kindAWS, kindGCP), kindAWS, []string{"aws", "gcp"}, 300)
	if len(by["wrong_source_record"]) != 0 || len(by["oversized_request_parameters"]) == 0 {
		t.Fatalf("mixed run: %v", keys(by))
	}
	// single-source run but the other source is not linked: no foreign records
	by = collect(t, registry(kindAWS), kindAWS, []string{"aws"}, 300)
	if len(by["wrong_source_record"]) != 0 {
		t.Fatal("foreign record without a foreign source")
	}
	by = collect(t, registry(), kindOkta, []string{"okta"}, 50)
	if len(by["wrong_source_record"]) != 0 {
		t.Fatal("okta foreign")
	}
}

func TestFallbackForUnknownSources(t *testing.T) {
	for _, kind := range []string{"github.audit", "google.workspace", "example.log"} {
		by := collect(t, registry(), kind, []string{"aws", "x"}, 200)
		wantClasses(t, by, "truncated_json", "duplicate_event_id_mutated_payload")
		for _, p := range by["duplicate_event_id_mutated_payload"] {
			if len(p.rec["mutated"].(string)) != 8 || p.rec["id"] != "id-1" || p.rec["n"] != float64(12345678901234567) {
				t.Fatal(p.rec)
			}
			if !strings.Contains(p.raw, "12345678901234567") {
				t.Fatal("number precision lost: " + p.raw)
			}
		}
	}
}

func TestNonObjectAndRate(t *testing.T) {
	c := core.NewCtx(1)
	in := New(registry(), c, 1, []string{"x"})
	e, _ := good("example.log")
	for _, r := range []any{"{bad", []any{1}, nil, make(chan int), json.RawMessage(" "), json.RawMessage("[1]"), json.RawMessage("{bad")} {
		if out := in.Inject(c, e, r); out != nil {
			t.Fatalf("%v produced %v", r, out)
		}
	}
	if out := in.Inject(c, e, json.RawMessage(`{"a":1}`)); len(out) != 1 {
		t.Fatal("RawMessage object should be poisoned")
	}
	e.Label.EventID = nil
	if out := in.Inject(c, e, map[string]any{"a": 1}); len(out) != 1 || out[0].Ev.Label.DerivedFrom != "" {
		t.Fatal("nil event id")
	}
	never := New(registry(), c, 0, []string{"x"})
	for i := 0; i < 100; i++ {
		if never.Inject(c, e, map[string]any{"a": 1}) != nil {
			t.Fatal("rate 0 injected")
		}
	}
}

func TestOddShapesDoNotPanic(t *testing.T) {
	// records whose nested fields are missing or have the wrong type must still be poisoned
	c := core.NewCtx(3)
	for _, kind := range []string{kindAWS, kindGCP, kindOkta} {
		in := New(registry(kindAWS, kindGCP), c, 1, []string{"x"})
		for i := 0; i < 200; i++ {
			e := &core.Ev{TS: 1, Source: kind}
			if len(in.Inject(c, e, map[string]any{"userIdentity": 5, "protoPayload": "s", "client": 1, "requestParameters": "s"})) != 1 {
				t.Fatal("no poison")
			}
		}
	}
	// a one-key record still truncates
	if s, _ := truncated(c, nil, nil, map[string]any{}); len(s.(string)) != 1 {
		t.Fatalf("%q", s)
	}
}

func TestClassesListMatchesWhatIsProduced(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range []string{kindAWS, kindGCP, kindOkta} {
		for r := range collect(t, registry(kindAWS, kindGCP), k, []string{"s"}, 500) {
			seen[r] = true
		}
	}
	for _, c := range Classes() {
		if !seen[c] {
			t.Errorf("%s not produced", c)
		}
	}
	if len(seen) != len(Classes()) {
		t.Errorf("Classes() out of date: %v", seen)
	}
}

func TestDeterministic(t *testing.T) {
	a := collect(t, registry(kindAWS, kindGCP), kindAWS, []string{"aws"}, 100)
	b := collect(t, registry(kindAWS, kindGCP), kindAWS, []string{"aws"}, 100)
	if len(a) != len(b) {
		t.Fatal("class sets differ")
	}
	for k := range a {
		if len(a[k]) != len(b[k]) || a[k][0].raw != b[k][0].raw {
			t.Fatalf("%s differs between runs", k)
		}
	}
}

func TestInitHook(t *testing.T) {
	if engine.NewInjector == nil {
		t.Fatal("NewInjector not set")
	}
	in, err := engine.NewInjector(core.NewCtx(1), 0.5, []string{"example"})
	if err != nil || in == nil {
		t.Fatal(err)
	}
}

// --- end to end through the CLI, on the example source ---

func gen(t *testing.T, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	code := cli.Main(&cli.Env{Ctx: context.Background(), Registry: core.Default, Stdout: &out, Stderr: &errb}, args)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	return out.String()
}

func TestEndToEndLabelsAlignAndReplayRoundTrips(t *testing.T) {
	dir := t.TempDir()
	ev, lab := filepath.Join(dir, "e.jsonl"), filepath.Join(dir, "l.jsonl")
	mk := func(out string, extra ...string) []string {
		return append([]string{"generate", "-n", "3000", "--end", "2026-11-01T00:00:00Z", "--days", "1", "--duplicates", "0",
			"--sources", "example=1", "--poison", "0.05", "-o", out, "-q"}, extra...)
	}
	gen(t, mk(ev, "--labels", lab)...)
	events, _ := os.ReadFile(ev)
	labels, _ := os.ReadFile(lab)
	el := strings.Split(strings.TrimSuffix(string(events), "\n"), "\n")
	ll := strings.Split(strings.TrimSuffix(string(labels), "\n"), "\n")
	if len(el) != len(ll) {
		t.Fatalf("%d lines, %d labels", len(el), len(ll))
	}
	nPoison, nInvalid := 0, 0
	for i := range el {
		var l core.Label
		if err := json.Unmarshal([]byte(ll[i]), &l); err != nil {
			t.Fatal(err)
		}
		valid := json.Valid([]byte(el[i]))
		if l.Scenario != "poison" {
			if l.Poison != "" || !valid {
				t.Fatalf("line %d: good event mislabelled or invalid", i)
			}
			continue
		}
		nPoison++
		if l.Poison == "" || l.DerivedFrom == "" || l.Attribution != nil {
			t.Fatalf("bad poison label %s", ll[i])
		}
		if !valid {
			nInvalid++
			if l.Poison != "truncated_json" || l.EventID != nil {
				t.Fatalf("invalid line labelled %s", ll[i])
			}
		}
	}
	if nPoison-nInvalid < 1 || nInvalid < 1 || len(el)-nPoison != 3000 {
		t.Fatalf("poison=%d invalid=%d total=%d", nPoison, nInvalid, len(el))
	}
	// determinism
	ev2 := filepath.Join(dir, "e2.jsonl")
	gen(t, mk(ev2)...)
	if b, _ := os.ReadFile(ev2); !bytes.Equal(b, events) {
		t.Fatal("same seed gave different output")
	}
	// replay round trip, byte identical, truncated lines included
	back := gen(t, "replay", ev, "-q")
	if back != string(events) {
		t.Fatal("replay changed bytes")
	}
}

func TestNoPoisonByDefault(t *testing.T) {
	out := gen(t, "generate", "-n", "500", "--end", "2026-11-01T00:00:00Z", "--days", "1", "-q", "--sources", "example=1", "--labels", filepath.Join(t.TempDir(), "l"))
	if strings.Contains(out, "mutated") {
		t.Fatal("poison without --poison")
	}
}

func TestForeignFallbackIsNeverTheGoodRecord(t *testing.T) {
	e, rec := good(kindAWS)
	out, reason := foreign(core.NewCtx(1), registry(), e, rec)
	m, ok := out.(map[string]any)
	if reason != "wrong_source_record" || !ok || len(m) != 0 {
		t.Fatalf("got %v, %q", out, reason)
	}
}

// Guards against stray files (for example a mistyped -o redirect) being committed into the package.
func TestPackageDirHoldsOnlyGoAndTestdata(t *testing.T) {
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() != "testdata" && !strings.HasSuffix(e.Name(), ".go") {
			t.Errorf("unexpected file %q in internal/poison", e.Name())
		}
	}
}

// The real GitHub and Workspace sources take the generic classes, applied to their actual baseline records.
func TestGitHubAndWorkspaceUseGenericClasses(t *testing.T) {
	for _, kind := range []string{github.Kind, workspace.Kind} {
		src, ok := core.Default.ByKind(kind)
		if !ok {
			t.Fatalf("%s not registered", kind)
		}
		c := core.NewCtx(11)
		in := New(core.Default, c, 1, []string{src.Name()})
		seen := map[string]bool{}
		for i := 0; i < 80; i++ {
			e := src.Baseline(c, 1.7e9)
			rendered, _ := deepCopy(e.Record)
			outs := in.Inject(c, &e, rendered)
			if len(outs) != 1 {
				t.Fatalf("%s: no poison", kind)
			}
			l := outs[0].Ev.Label
			seen[l.Poison] = true
			if l.Source != kind || l.Scenario != "poison" || l.DerivedFrom != *e.Label.EventID {
				t.Fatalf("%s: bad label %+v", kind, l)
			}
		}
		if len(seen) != 2 || !seen["truncated_json"] || !seen["duplicate_event_id_mutated_payload"] {
			t.Fatalf("%s: classes %v", kind, seen)
		}
	}
}
